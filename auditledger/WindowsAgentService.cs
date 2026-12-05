using System;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;

public sealed class WindowsAgentService : ServiceBase {
    private Process worker;
    private readonly object gate = new object();
    private bool stopping;

    private WindowsAgentService() {
        ServiceName = "AuditLedgerAgent";
    }

    public static void Main() {
        Run(new WindowsAgentService());
    }

    protected override void OnStart(string[] args) {
        string directory = AppDomain.CurrentDomain.BaseDirectory;
        string powershell = Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe");
        string data = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.CommonApplicationData), "AuditLedgerAgent");
        lock (gate) {
            worker = new Process();
            worker.StartInfo = new ProcessStartInfo(powershell, "-NoProfile -NonInteractive -ExecutionPolicy RemoteSigned -File \"" +
                Path.Combine(directory, "endpoint_agent.ps1") + "\" -State \"" + data + "\"");
            worker.StartInfo.WorkingDirectory = directory;
            worker.StartInfo.UseShellExecute = false;
            worker.StartInfo.CreateNoWindow = true;
            worker.EnableRaisingEvents = true;
            worker.Exited += OnWorkerExit;
            worker.Start();
        }
    }

    private void OnWorkerExit(object sender, EventArgs args) {
        lock (gate) {
            if (stopping) return;
            ExitCode = 1067;
        }
        Stop();
    }

    protected override void OnStop() {
        lock (gate) {
            stopping = true;
            if (worker == null) return;
            if (!worker.HasExited) worker.Kill();
            worker.Dispose();
            worker = null;
        }
    }
}
