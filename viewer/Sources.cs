// Sources.cs - where records come from (a JSON Lines file, TgcClient.exe live, or a timed replay of
// a file), and the background pipeline that parses them and evaluates the display filter off the
// UI thread. The UI only takes finished batches on a timer, so a fast stream can never flood it.
using System;
using System.Collections.Concurrent;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Text;
using System.Threading;

namespace TgcViewer
{
    abstract class LineSource : IDisposable
    {
        public readonly ConcurrentQueue<string> Lines = new ConcurrentQueue<string>();
        public volatile bool Finished;
        public volatile string Error;
        public abstract string Describe();
        public abstract bool IsLive { get; }
        public abstract void Start();
        public virtual void Dispose() { }
    }

    sealed class FileSource : LineSource
    {
        readonly string path;
        Thread th;
        volatile bool stop;
        public FileSource(string path) { this.path = path; }
        public override string Describe() => Path.GetFileName(path);
        public override bool IsLive => false;

        public override void Start()
        {
            th = new Thread(() =>
            {
                try
                {
                    using (var fs = new FileStream(path, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete, 1 << 20))
                    using (var sr = new StreamReader(fs, Encoding.UTF8))
                    {
                        string line;
                        while (!stop && (line = sr.ReadLine()) != null)
                        {
                            if (line.Length > 0) Lines.Enqueue(line);
                            while (!stop && Lines.Count > 50000) Thread.Sleep(5);
                        }
                    }
                }
                catch (Exception ex) { Error = ex.Message; }
                Finished = true;
            }) { IsBackground = true, Name = "file reader" };
            th.Start();
        }

        public override void Dispose() { stop = true; }
    }

    /// <summary>Plays a capture file back at a fixed rate, as if it were live (testing / demos).</summary>
    sealed class ReplaySource : LineSource
    {
        readonly string path;
        readonly int perSecond;
        volatile bool stop;
        public ReplaySource(string path, int perSecond) { this.path = path; this.perSecond = Math.Max(1, perSecond); }
        public override string Describe() => "replay of " + Path.GetFileName(path) + " at " + perSecond + "/s";
        public override bool IsLive => true;

        public override void Start()
        {
            new Thread(() =>
            {
                try
                {
                    using (var sr = new StreamReader(path, Encoding.UTF8))
                    {
                        var sw = Stopwatch.StartNew();
                        long sent = 0;
                        string line;
                        while (!stop && (line = sr.ReadLine()) != null)
                        {
                            Lines.Enqueue(line);
                            sent++;
                            long due = (long)(sw.Elapsed.TotalSeconds * perSecond);
                            if (sent > due) Thread.Sleep((int)Math.Min(50, (sent - due) * 1000 / perSecond + 1));
                        }
                    }
                }
                catch (Exception ex) { Error = ex.Message; }
                Finished = true;
            }) { IsBackground = true, Name = "replay" }.Start();
        }

        public override void Dispose() { stop = true; }
    }

    /// <summary>Runs TgcClient.exe and reads its JSON Lines. The client does the pinned-key handshake
    /// and AES-GCM decryption, so there is one tested implementation of the secure channel.</summary>
    sealed class LiveSource : LineSource
    {
        readonly string clientPath;
        Process proc;
        public LiveSource(string clientPath) { this.clientPath = clientPath; }
        public override string Describe() => "live: \\\\.\\pipe\\TheGreatCollector";
        public override bool IsLive => true;

        public static string FindClient()
        {
            string here = Path.Combine(AppDomain.CurrentDomain.BaseDirectory, "TgcClient.exe");
            if (File.Exists(here)) return here;
            string pf = Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ProgramFiles), "TheGreatCollector", "TgcClient.exe");
            return File.Exists(pf) ? pf : null;
        }

        public override void Start()
        {
            var psi = new ProcessStartInfo(clientPath)
            {
                UseShellExecute = false, CreateNoWindow = true,
                RedirectStandardOutput = true, RedirectStandardError = true, StandardOutputEncoding = Encoding.UTF8,
            };
            proc = new Process { StartInfo = psi, EnableRaisingEvents = true };
            proc.OutputDataReceived += (s, e) => { if (!string.IsNullOrEmpty(e.Data)) Lines.Enqueue(e.Data); };
            proc.ErrorDataReceived += (s, e) =>
            {
                if (string.IsNullOrEmpty(e.Data) || e.Data.StartsWith("connected", StringComparison.Ordinal)) return;
                Error = e.Data.Contains("connect failed (5)")
                    ? "Access denied to the telemetry pipe: use Capture > Restart as Administrator, or join the 'TheGreatCollector Readers' group."
                    : e.Data.Contains("connect failed (2)") ? "The TheGreatCollector service is not running."
                    : e.Data;
            };
            proc.Exited += (s, e) => Finished = true;
            proc.Start();
            proc.BeginOutputReadLine();
            proc.BeginErrorReadLine();
        }

        public override void Dispose()
        {
            try { if (proc != null && !proc.HasExited) proc.Kill(); }
            catch (InvalidOperationException) { }
            catch (System.ComponentModel.Win32Exception) { }
            proc?.Dispose();
        }
    }

    /// <summary>Background parser: lines -> Rec, display filter evaluated here, finished batches
    /// queued for the UI. The filter can change at any time; each Rec records the filter version it
    /// was evaluated against so the UI can re-check stragglers.</summary>
    sealed class Pipeline : IDisposable
    {
        public readonly ConcurrentQueue<List<Rec>> Batches = new ConcurrentQueue<List<Rec>>();
        readonly LineSource src;
        readonly RecordFactory factory;
        readonly RecFields fields;
        Thread th;
        volatile bool stop;
        volatile DisplayFilter filter = DisplayFilter.All;
        volatile int filterVersion;
        public volatile bool Drained;          // source finished and every line parsed
        public int ParseErrors => factory.ParseErrors;
        public long Parsed;
        public long Dropped;                   // lines discarded because the stream outran the parser
        public volatile string Fault;          // unexpected parser error (the line is skipped, parsing continues)

        public Pipeline(LineSource src, RecordFactory factory)
        {
            this.src = src;
            this.factory = factory;
            fields = new RecFields(factory.Names);
        }

        public void SetFilter(DisplayFilter f, int version) { filter = f; filterVersion = version; }

        public void Start()
        {
            src.Start();
            th = new Thread(Run) { IsBackground = true, Name = "parser" };
            th.Start();
        }

        void Run()
        {
            var batch = new List<Rec>(4096);
            while (!stop)
            {
                string line;
                int n = 0;
                var f = filter;
                int v = filterVersion;
                // A live stream faster than parsing must not grow memory without bound: shed the
                // oldest unparsed lines and say how many (shown in the status bar).
                if (src.IsLive && src.Lines.Count > 1000000)
                {
                    for (int k = 0; k < 250000 && src.Lines.TryDequeue(out line); k++) Interlocked.Increment(ref Dropped);
                }
                while (n < 4096 && src.Lines.TryDequeue(out line))
                {
                    n++;
                    Rec r;
                    try
                    {
                        r = factory.FromLine(line);
                        if (r == null) continue;
                        r.Pass = f.Match(fields.For(r));
                        r.FilterVersion = v;
                    }
                    catch (Exception ex) when (!(ex is OutOfMemoryException))
                    {
                        // one bad record must never stop the whole stream
                        factory.ParseErrors++;
                        Fault = ex.GetType().Name + ": " + ex.Message;
                        continue;
                    }
                    batch.Add(r);
                }
                Interlocked.Add(ref Parsed, n);
                if (batch.Count > 0)
                {
                    Batches.Enqueue(batch);
                    batch = new List<Rec>(4096);
                }
                if (n == 0)
                {
                    if (src.Finished && src.Lines.IsEmpty) { Drained = true; return; }
                    Thread.Sleep(20);
                }
                // back-pressure: the UI takes batches every half second; never run far ahead of it
                // (~100k parsed records in flight at most: each one costs memory until displayed)
                while (!stop && Batches.Count > 24) Thread.Sleep(10);
            }
        }

        public void Dispose()
        {
            stop = true;
            src.Dispose();
        }
    }
}
