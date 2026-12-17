using System;
using System.Diagnostics;
using System.IO;
using System.ServiceProcess;
using System.Threading;

public class SightlineTempScannerService : ServiceBase
{
    private readonly string serviceName;
    private readonly string scannerPath;
    private Process scanner;

    public SightlineTempScannerService(string name, string path)
    {
        serviceName = name;
        scannerPath = path;
        ServiceName = name;
        CanStop = true;
        CanShutdown = true;
    }

    private void DeleteService()
    {
        try
        {
            ProcessStartInfo info = new ProcessStartInfo("sc.exe", "delete \"" + serviceName + "\"");
            info.CreateNoWindow = true;
            info.UseShellExecute = false;
            info.WindowStyle = ProcessWindowStyle.Hidden;
            Process cleanup = Process.Start(info);
            if (cleanup != null)
            {
                cleanup.WaitForExit(10000);
            }
        }
        catch
        {
        }
    }

    protected override void OnStart(string[] args)
    {
        Thread worker = new Thread(delegate()
        {
            try
            {
                string powershell = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), @"WindowsPowerShell\v1.0\powershell.exe");
                if (!File.Exists(powershell))
                {
                    powershell = "powershell.exe";
                }
                ProcessStartInfo info = new ProcessStartInfo(powershell, "-NoProfile -NonInteractive -ExecutionPolicy Bypass -File \"" + scannerPath + "\"");
                info.CreateNoWindow = true;
                info.UseShellExecute = false;
                info.WindowStyle = ProcessWindowStyle.Hidden;
                scanner = Process.Start(info);
                if (scanner != null)
                {
                    scanner.WaitForExit();
                }
            }
            catch
            {
            }
            DeleteService();
            try
            {
                Stop();
            }
            catch
            {
            }
            Thread.Sleep(1000);
            Environment.Exit(0);
        });
        worker.IsBackground = true;
        worker.Start();
    }

    protected override void OnStop()
    {
        try
        {
            if (scanner != null && !scanner.HasExited)
            {
                scanner.Kill();
            }
        }
        catch
        {
        }
    }

    public static void Main()
    {
        string[] args = Environment.GetCommandLineArgs();
        string name = args.Length > 1 ? args[1] : "SightlineTempScanner";
        string path = args.Length > 2 ? args[2] : Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "scanner.ps1");
        ServiceBase.Run(new SightlineTempScannerService(name, path));
    }
}
