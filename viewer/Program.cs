// Program.cs - entry point and command line.
//
//   TgcViewer.exe                          welcome page (open a file, or capture live)
//   TgcViewer.exe <file.jsonl>             open a capture (also --open <file>)
//   TgcViewer.exe --live                   capture live from the service (via TgcClient.exe)
//   TgcViewer.exe --replay <file> [--rate N]   play a capture back as if live, N records/s (default 2000)
//   --filter "<display filter>"            start with a display filter
//   --autoscroll                           start with auto-scroll on
// Automation (used to check the viewer without a person at the screen):
//   --report <out.txt>      counts, filter checks and coloring statistics when loading finishes
//   --screenshot <out.png>  window screenshot when loading finishes; --select <row> selects a row first,
//                           --expand expands the details tree, --dialog <name> also shoots a dialog
//                           (conversations, hierarchy, processes, tree, follow, coloring, reference)
//   --exit                  close when the outputs are written
using System;
using System.Windows.Forms;

namespace TgcViewer
{
    sealed class Options
    {
        public string Open, Report, Screenshot, Filter, Replay, Dialog, FilterTest;
        public bool Live, ExitWhenDone, AutoScroll, ExpandAll, HighlightData, KeepSelection;
        public int SelectRow = -1, Rate = 2000;

        public static Options Parse(string[] a)
        {
            var o = new Options();
            for (int i = 0; i < a.Length; i++)
            {
                string x = a[i];
                string Next() => i + 1 < a.Length ? a[++i] : null;
                switch (x)
                {
                    case "--live": o.Live = true; break;
                    case "--exit": o.ExitWhenDone = true; break;
                    case "--autoscroll": o.AutoScroll = true; break;
                    case "--expand": o.ExpandAll = true; break;
                    case "--highlight-data": o.HighlightData = true; break;
                    case "--open": o.Open = Next(); break;
                    case "--replay": o.Replay = Next(); break;
                    case "--rate": int.TryParse(Next(), out o.Rate); break;
                    case "--filter": o.Filter = Next(); break;
                    case "--report": o.Report = Next(); break;
                    case "--screenshot": o.Screenshot = Next(); break;
                    case "--dialog": o.Dialog = Next(); break;
                    case "--select": int.TryParse(Next(), out o.SelectRow); break;
                    case "--filter-test": o.FilterTest = Next(); break;          // switch filters like a user and check visibility
                    case "--keep-selection": o.KeepSelection = true; break;     // ...with the selection kept (file-style)
                    default: if (!x.StartsWith("--", StringComparison.Ordinal)) o.Open = x; break;
                }
            }
            return o;
        }
    }

    static class Program
    {
        [STAThread]
        static void Main(string[] args)
        {
            Application.EnableVisualStyles();
            Application.SetCompatibleTextRenderingDefault(false);
            // Never die silently: report the error, log it, keep running when possible.
            string log = System.IO.Path.Combine(System.IO.Path.GetTempPath(), "TgcViewer-errors.log");
            Application.SetUnhandledExceptionMode(UnhandledExceptionMode.CatchException);
            Application.ThreadException += (s, e) =>
            {
                try { System.IO.File.AppendAllText(log, DateTime.Now.ToString("s") + " " + e.Exception + Environment.NewLine); } catch (System.IO.IOException) { }
                MessageBox.Show(e.Exception.Message + "\n\nDetails were written to " + log, "TgcViewer error", MessageBoxButtons.OK, MessageBoxIcon.Error);
            };
            AppDomain.CurrentDomain.UnhandledException += (s, e) =>
            {
                try { System.IO.File.AppendAllText(log, DateTime.Now.ToString("s") + " FATAL " + e.ExceptionObject + Environment.NewLine); } catch (System.IO.IOException) { }
            };
            Application.Run(new MainForm(Options.Parse(args)));
        }
    }
}
