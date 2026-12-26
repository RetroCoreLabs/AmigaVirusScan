//
// SPDX-License-Identifier: MIT
// Copyright (c) 1985-2026 Ronny Hansen
// RetroCore Labs
// AmigaVirusScan - finds and removes boot block viruses in Amiga floppy disk images
//

using System;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Net.Http;
using System.Net.Sockets;
using System.Threading.Tasks;
using AmigaVirusScan.Core;
using AmigaVirusScan.Desktop.Services.Mcp;
using Avalonia.Headless.NUnit;
using ModelContextProtocol.Client;
using ModelContextProtocol.Protocol;
using NUnit.Framework;

namespace AmigaVirusScan.Desktop.Tests;

/// <summary>
/// The MCP server inside the window. The calls go over real HTTP on a free port, never on the
/// program's own port.
/// </summary>
[TestFixture]
public sealed class ScanMcpServerTests
{
    private delegate Task<bool> Condition();

    [AvaloniaTest]
    public async Task Every_command_is_a_tool_and_two_clients_see_one_state()
    {
        using WindowHost host = new WindowHost();
        await using ScanMcpServer server = await ScanMcpServer.StartAsync(host.Window, FreePort());
        await using McpClient one = await Connect(server);
        await using McpClient two = await Connect(server);

        IList<McpClientTool> tools = await one.ListToolsAsync();
        Assert.That(tools, Has.Count.EqualTo(host.Window.Commands.Count));

        await Call(one, "ui_sidepanel_set", "state", "narrow");
        Assert.That(await Call(two, "ui_state"), Does.Contain("\"sidePanel\": \"Narrow\""));

        CallToolResult wrong = await two.CallToolAsync("ui_sidepanel_set", new Dictionary<string, object?> { ["state"] = "wide" });
        Assert.That(wrong.IsError, Is.True);
        CallToolResult extra = await two.CallToolAsync("ui_state", new Dictionary<string, object?> { ["x"] = "1" });
        Assert.That(extra.IsError, Is.True, "an argument the tool does not have is refused");
    }

    [AvaloniaTest]
    public async Task A_client_can_scan_and_repair_but_the_question_is_never_skipped()
    {
        using WindowHost host = new WindowHost();
        string path = host.WriteSuspicious("bad.adf");
        byte[] before = File.ReadAllBytes(path);
        await using ScanMcpServer server = await ScanMcpServer.StartAsync(host.Window, FreePort());
        await using McpClient client = await Connect(server);

        await Call(client, "ui_scan_add", "path", path);
        await Until(async () => (await Call(client, "ui_state")).Contains("\"verdict\": \"NOT SCANNED\"", StringComparison.Ordinal));
        await Until(async () => (await Call(client, "ui_state")).Contains("\"busy\": false", StringComparison.Ordinal));

        await Call(client, "ui_scan_start");
        await Until(async () => (await Call(client, "ui_state")).Contains("\"verdict\": \"SUSPICIOUS\"", StringComparison.Ordinal));
        await Until(async () => (await Call(client, "ui_state")).Contains("\"busy\": false", StringComparison.Ordinal));

        await Call(client, "ui_repair_start");
        await Until(async () => (await Call(client, "ui_state")).Contains(MainWindow.InstallWord, StringComparison.Ordinal));
        Assert.That(File.ReadAllBytes(path), Is.EqualTo(before), "nothing is written before the answer");

        CallToolResult refused = await client.CallToolAsync("ui_scan_clear", new Dictionary<string, object?>());
        Assert.That(refused.IsError, Is.True, "other commands wait for the answer");

        await Call(client, "ui_dialog_answer", "button", MainWindow.InstallWord);
        await Until(async () => (await Call(client, "ui_state")).Contains("\"verdict\": \"CLEAN\"", StringComparison.Ordinal));
        Assert.That(File.ReadAllBytes(path + BootBlockRepairer.BackupSuffix), Is.EqualTo(WindowHost.SuspiciousBlock()));
        await Until(() => Task.FromResult(!host.Window.IsBusy));
    }

    [AvaloniaTest]
    public async Task A_taken_port_is_said_and_no_other_port_is_picked()
    {
        using WindowHost host = new WindowHost();
        TcpListener holder = new TcpListener(IPAddress.Loopback, 0);
        holder.Start();
        try
        {
            int port = ((IPEndPoint)holder.LocalEndpoint).Port;
            InvalidOperationException? refused = null;
            try
            {
                await using ScanMcpServer server = await ScanMcpServer.StartAsync(host.Window, port);
            }
            catch (InvalidOperationException ex)
            {
                refused = ex;
            }

            Assert.That(refused, Is.Not.Null);
            Assert.That(refused!.Message, Does.Contain("port " + port).And.Contain("already in use"));
            host.Window.ShowMcp("MCP off", refused.Message);
            Assert.That(host.Window.Frame.ErrorMessage, Is.EqualTo(refused.Message));
        }
        finally
        {
            holder.Stop();
        }
    }

    // A web page that points its own name at 127.0.0.1 must not reach the tools.
    [AvaloniaTest]
    public async Task A_call_under_another_host_name_is_refused()
    {
        using WindowHost host = new WindowHost();
        await using ScanMcpServer server = await ScanMcpServer.StartAsync(host.Window, FreePort());
        using HttpClient http = new HttpClient();
        using HttpRequestMessage request = new HttpRequestMessage(HttpMethod.Post, server.Url);
        request.Headers.Host = "example.test";
        using HttpResponseMessage answer = await http.SendAsync(request);
        Assert.That(answer.StatusCode, Is.EqualTo(HttpStatusCode.Forbidden));
    }

    private static Task<McpClient> Connect(ScanMcpServer server)
        => McpClient.CreateAsync(new HttpClientTransport(new HttpClientTransportOptions { Endpoint = new Uri(server.Url) }));

    private static async Task<string> Call(McpClient client, string tool, string? argument = null, string? value = null)
    {
        Dictionary<string, object?> arguments = new Dictionary<string, object?>();
        if (argument != null)
        {
            arguments[argument] = value;
        }

        CallToolResult result = await client.CallToolAsync(tool, arguments);
        string text = ((TextContentBlock)result.Content[0]).Text;
        Assert.That(result.IsError, Is.Not.True, tool + ": " + text);
        return text;
    }

    // Asks until the condition holds, or fails after 30 seconds.
    private static async Task Until(Condition condition)
    {
        DateTime end = DateTime.UtcNow.AddSeconds(30);
        while (!await condition())
        {
            Assert.That(DateTime.UtcNow, Is.LessThan(end), "timed out");
            await Task.Delay(20);
        }
    }

    private static int FreePort()
    {
        TcpListener probe = new TcpListener(IPAddress.Loopback, 0);
        probe.Start();
        int port = ((IPEndPoint)probe.LocalEndpoint).Port;
        probe.Stop();
        return port;
    }
}
