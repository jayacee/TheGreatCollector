// Settings.cs - persisted preferences (%APPDATA%\TgcViewer\settings.txt), coloring rules and the
// Coloring Rules editor.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Windows.Forms;

namespace TgcViewer
{
    enum TimeFormat { SinceStart, SincePrevious, TimeOfDay, DateTime, UtcDateTime }

    sealed class ColorRule
    {
        public string Name, Filter;
        public bool Enabled = true;
        public Color Fore = Color.Black, Back = Color.White;
        public DisplayFilter Compiled;            // null when the filter is invalid
        public ColorRule Clone() => new ColorRule { Name = Name, Filter = Filter, Enabled = Enabled, Fore = Fore, Back = Back, Compiled = Compiled };
    }

    sealed class Settings
    {
        public List<ColorRule> Rules = new List<ColorRule>();
        public List<string> FilterHistory = new List<string>();
        public List<KeyValuePair<string, string>> SavedFilters = new List<KeyValuePair<string, string>>();
        public List<string> Recent = new List<string>();
        public TimeFormat Time = TimeFormat.SinceStart;
        public bool Colorize = true, AutoScroll = false;
        public float Zoom = 9f;
        public int Capacity = 1000000;

        static string Dir => Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData), "TgcViewer");
        static string FilePath => Path.Combine(Dir, "settings.txt");

        public static List<ColorRule> DefaultRules() => new List<ColorRule>
        {
            R("Alerts (spoofed parent, remote thread, injected code, sensor data loss)", "alert", Color.FromArgb(255, 92, 92), Color.Black),
            R("Failed operations", "failed", Color.FromArgb(160, 0, 0), Color.FromArgb(255, 220, 220)),
            R("Scripts (PowerShell script blocks, AMSI scans)", "script", Color.Black, Color.FromArgb(255, 233, 168)),
            R("Scheduled tasks", "task", Color.Black, Color.FromArgb(255, 214, 240)),
            R("Cross-process handle access", "handle_op", Color.Black, Color.FromArgb(240, 218, 255)),
            R("Aggregated repeats", "aggregate", Color.FromArgb(110, 110, 110), Color.FromArgb(238, 238, 238)),
            R("Sensor health", "sensor_stats || coverage || policy", Color.FromArgb(80, 80, 80), Color.FromArgb(255, 255, 210)),
            R("DNS", "dns || mdns || llmnr", Color.Black, Color.FromArgb(218, 238, 255)),
            R("TLS / QUIC", "tls || quic", Color.Black, Color.FromArgb(231, 230, 255)),
            R("HTTP", "http", Color.Black, Color.FromArgb(228, 255, 199)),
            R("Network", "net || snap_socket || src == packet", Color.Black, Color.FromArgb(240, 240, 255)),
            R("Process start / exit", "process_create || process_exit", Color.Black, Color.FromArgb(200, 255, 200)),
            R("Threads and images", "thread || image_load", Color.FromArgb(70, 70, 70), Color.FromArgb(246, 246, 246)),
            R("Registry writes", "registry && (class == 1 || class == 0 || class == 2 || class == 27 || class == 38)", Color.Black, Color.FromArgb(255, 230, 190)),
            R("Registry reads", "registry", Color.FromArgb(90, 90, 90), Color.FromArgb(255, 250, 238)),
            R("File content", "content", Color.Black, Color.FromArgb(214, 248, 240)),
            R("File writes", "file_write || file_setinfo || usn", Color.Black, Color.FromArgb(255, 240, 220)),
            R("File activity", "file", Color.Black, Color.FromArgb(236, 247, 255)),
            R("Snapshots and ETW", "snap || etw || pe", Color.FromArgb(80, 80, 80), Color.FromArgb(234, 234, 234)),
        };

        static ColorRule R(string name, string filter, Color fore, Color back) =>
            new ColorRule { Name = name, Filter = filter, Fore = fore, Back = back };

        static List<KeyValuePair<string, string>> DefaultSaved() => new List<KeyValuePair<string, string>>
        {
            new KeyValuePair<string, string>("Alerts", "alert"),
            new KeyValuePair<string, string>("Failures", "failed"),
            new KeyValuePair<string, string>("Scripts", "script"),
            new KeyValuePair<string, string>("Process starts", "process_create"),
            new KeyValuePair<string, string>("Lookups by process", "type == dns"),
            new KeyValuePair<string, string>("Handle access", "handle_op && !(proc == \"MsMpEng.exe\")"),
            new KeyValuePair<string, string>("Network payload", "src == packet"),
            new KeyValuePair<string, string>("DNS", "dns"),
            new KeyValuePair<string, string>("Registry writes", "registry && (class == 1 || class == 0 || class == 2)"),
            new KeyValuePair<string, string>("File writes with content", "content && method == write_at_close"),
            new KeyValuePair<string, string>("Hide registry reads", "!(registry && (class == 29 || class == 23 || class == 7 || class == 5 || class == 6))"),
        };

        public static Settings Load()
        {
            var s = new Settings();
            try
            {
                if (File.Exists(FilePath))
                {
                    foreach (var line in File.ReadAllLines(FilePath))
                    {
                        int eq = line.IndexOf('=');
                        if (eq <= 0) continue;
                        string k = line.Substring(0, eq), v = line.Substring(eq + 1);
                        switch (k)
                        {
                            case "rule":
                            {
                                var p = v.Split('\t');
                                if (p.Length == 5)
                                    s.Rules.Add(new ColorRule { Enabled = p[0] == "1", Name = p[1], Fore = ColorTranslator.FromHtml(p[2]), Back = ColorTranslator.FromHtml(p[3]), Filter = p[4] });
                                break;
                            }
                            case "filter": s.FilterHistory.Add(v); break;
                            case "saved": { var p = v.Split('\t'); if (p.Length == 2) s.SavedFilters.Add(new KeyValuePair<string, string>(p[0], p[1])); break; }
                            case "recent": s.Recent.Add(v); break;
                            case "time": Enum.TryParse(v, out s.Time); break;
                            case "colorize": s.Colorize = v == "1"; break;
                            case "autoscroll": s.AutoScroll = v == "1"; break;
                            case "zoom": float.TryParse(v, NumberStyles.Float, CultureInfo.InvariantCulture, out s.Zoom); break;
                            case "capacity": int.TryParse(v, out s.Capacity); break;
                        }
                    }
                }
            }
            catch (IOException) { }
            catch (FormatException) { }
            if (s.Rules.Count == 0) s.Rules = DefaultRules();
            else
            {
                // rules added in a newer version: insert them where they sit in the defaults, keep the user's own
                var defaults = DefaultRules();
                for (int i = 0; i < defaults.Count; i++)
                {
                    if (s.Rules.Any(r => r.Name == defaults[i].Name)) continue;
                    int at = i == 0 ? 0 : s.Rules.FindIndex(r => r.Name == defaults[i - 1].Name) + 1;
                    s.Rules.Insert(at <= 0 ? Math.Min(i, s.Rules.Count) : at, defaults[i]);
                }
            }
            if (s.SavedFilters.Count == 0) s.SavedFilters = DefaultSaved();
            if (s.Zoom < 6 || s.Zoom > 24) s.Zoom = 9f;
            if (s.Capacity < 10000) s.Capacity = 1000000;
            CompileRules(s.Rules);
            return s;
        }

        public static void CompileRules(List<ColorRule> rules)
        {
            foreach (var r in rules) { string err; DisplayFilter.TryCompile(r.Filter, out r.Compiled, out err); }
        }

        public void Save()
        {
            try
            {
                Directory.CreateDirectory(Dir);
                var lines = new List<string>();
                foreach (var r in Rules)
                    lines.Add("rule=" + (r.Enabled ? "1" : "0") + "\t" + r.Name.Replace("\t", " ") + "\t" + ColorTranslator.ToHtml(r.Fore) + "\t" + ColorTranslator.ToHtml(r.Back) + "\t" + r.Filter.Replace("\t", " "));
                foreach (var f in FilterHistory.Take(30)) lines.Add("filter=" + f);
                foreach (var f in SavedFilters) lines.Add("saved=" + f.Key.Replace("\t", " ") + "\t" + f.Value.Replace("\t", " "));
                foreach (var f in Recent.Take(10)) lines.Add("recent=" + f);
                lines.Add("time=" + Time);
                lines.Add("colorize=" + (Colorize ? "1" : "0"));
                lines.Add("autoscroll=" + (AutoScroll ? "1" : "0"));
                lines.Add("zoom=" + Zoom.ToString(CultureInfo.InvariantCulture));
                lines.Add("capacity=" + Capacity);
                File.WriteAllLines(FilePath, lines);
            }
            catch (IOException) { }
            catch (UnauthorizedAccessException) { }
        }

        public void RememberFilter(string f)
        {
            if (string.IsNullOrWhiteSpace(f)) return;
            FilterHistory.Remove(f);
            FilterHistory.Insert(0, f);
            if (FilterHistory.Count > 30) FilterHistory.RemoveAt(30);
        }

        public void RememberFile(string f)
        {
            Recent.Remove(f);
            Recent.Insert(0, f);
            if (Recent.Count > 10) Recent.RemoveAt(10);
        }
    }

    /// <summary>View > Coloring Rules: ordered rules, first match wins (like Wireshark).</summary>
    sealed class ColoringRulesForm : Form
    {
        public List<ColorRule> Result;
        readonly List<ColorRule> rules;
        readonly ListView list = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, CheckBoxes = true, HideSelection = false, MultiSelect = false };
        readonly TextBox name = new TextBox { Dock = DockStyle.Fill }, filter = new TextBox { Dock = DockStyle.Fill, Font = new Font("Consolas", 9.5f) };
        readonly Label status = new Label { Dock = DockStyle.Fill, AutoSize = false, ForeColor = Color.DarkRed };
        bool loading;

        public ColoringRulesForm(List<ColorRule> current)
        {
            Text = "Coloring Rules";
            Size = new Size(900, 560);
            StartPosition = FormStartPosition.CenterParent;
            MinimizeBox = MaximizeBox = false;
            rules = current.Select(r => r.Clone()).ToList();
            list.Columns.Add("Name", 380);
            list.Columns.Add("Filter", 460);

            var edit = new TableLayoutPanel { Dock = DockStyle.Bottom, Height = 96, ColumnCount = 6, Padding = new Padding(6) };
            edit.ColumnStyles.Add(new ColumnStyle(SizeType.Absolute, 50));
            edit.ColumnStyles.Add(new ColumnStyle(SizeType.Percent, 100));
            for (int i = 0; i < 4; i++) edit.ColumnStyles.Add(new ColumnStyle(SizeType.AutoSize));
            edit.Controls.Add(new Label { Text = "Name", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 0);
            edit.Controls.Add(name, 1, 0);
            edit.SetColumnSpan(name, 5);
            edit.Controls.Add(new Label { Text = "Filter", AutoSize = true, Anchor = AnchorStyles.Left }, 0, 1);
            edit.Controls.Add(filter, 1, 1);
            var fg = new Button { Text = "Foreground...", AutoSize = true };
            var bg = new Button { Text = "Background...", AutoSize = true };
            edit.Controls.Add(fg, 2, 1);
            edit.Controls.Add(bg, 3, 1);
            edit.Controls.Add(status, 1, 2);
            edit.SetColumnSpan(status, 5);

            var side = new FlowLayoutPanel { Dock = DockStyle.Right, Width = 110, FlowDirection = FlowDirection.TopDown, Padding = new Padding(6) };
            Button B(string t, EventHandler h) { var b = new Button { Text = t, Width = 95 }; b.Click += h; side.Controls.Add(b); return b; }
            B("New", (s, e) => { rules.Insert(Sel() + 1, new ColorRule { Name = "New rule", Filter = "type == registry", Back = Color.LightYellow }); Fill(Sel() + 1); });
            B("Delete", (s, e) => { int i = Sel(); if (i >= 0) { rules.RemoveAt(i); Fill(Math.Min(i, rules.Count - 1)); } });
            B("Move up", (s, e) => { int i = Sel(); if (i > 0) { var r = rules[i]; rules.RemoveAt(i); rules.Insert(i - 1, r); Fill(i - 1); } });
            B("Move down", (s, e) => { int i = Sel(); if (i >= 0 && i < rules.Count - 1) { var r = rules[i]; rules.RemoveAt(i); rules.Insert(i + 1, r); Fill(i + 1); } });
            B("Defaults", (s, e) => { rules.Clear(); rules.AddRange(Settings.DefaultRules()); Settings.CompileRules(rules); Fill(0); });

            var buttons = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 40, FlowDirection = FlowDirection.RightToLeft, Padding = new Padding(6) };
            var cancel = new Button { Text = "Cancel", DialogResult = DialogResult.Cancel, Width = 90 };
            var ok = new Button { Text = "OK", Width = 90 };
            ok.Click += (s, e) => { Result = rules; DialogResult = DialogResult.OK; Close(); };
            buttons.Controls.Add(cancel);
            buttons.Controls.Add(ok);
            AcceptButton = ok;
            CancelButton = cancel;

            Controls.Add(list);
            Controls.Add(side);
            Controls.Add(edit);
            Controls.Add(buttons);

            list.SelectedIndexChanged += (s, e) => LoadSel();
            list.ItemChecked += (s, e) => { if (!loading && e.Item.Index < rules.Count) rules[e.Item.Index].Enabled = e.Item.Checked; };
            name.TextChanged += (s, e) => { int i = Sel(); if (!loading && i >= 0) { rules[i].Name = name.Text; list.Items[i].Text = name.Text; } };
            filter.TextChanged += (s, e) =>
            {
                int i = Sel();
                if (loading || i < 0) return;
                rules[i].Filter = filter.Text;
                string err;
                bool okf = DisplayFilter.TryCompile(filter.Text, out rules[i].Compiled, out err);
                filter.BackColor = okf ? Color.FromArgb(175, 255, 175) : Color.FromArgb(255, 175, 175);
                status.Text = okf ? "" : err;
                list.Items[i].SubItems[1].Text = filter.Text;
            };
            fg.Click += (s, e) => Pick(true);
            bg.Click += (s, e) => Pick(false);
            Fill(0);
        }

        int Sel() => list.SelectedIndices.Count > 0 ? list.SelectedIndices[0] : -1;

        void Fill(int select)
        {
            loading = true;
            list.BeginUpdate();
            list.Items.Clear();
            foreach (var r in rules)
                list.Items.Add(new ListViewItem(new[] { r.Name, r.Filter }) { Checked = r.Enabled, ForeColor = r.Fore, BackColor = r.Back });
            list.EndUpdate();
            loading = false;
            if (select >= 0 && select < list.Items.Count) { list.Items[select].Selected = true; list.Items[select].EnsureVisible(); }
            LoadSel();
        }

        void LoadSel()
        {
            int i = Sel();
            loading = true;
            name.Text = i >= 0 ? rules[i].Name : "";
            filter.Text = i >= 0 ? rules[i].Filter : "";
            filter.BackColor = i >= 0 && rules[i].Compiled == null ? Color.FromArgb(255, 175, 175) : SystemColors.Window;
            loading = false;
        }

        void Pick(bool fore)
        {
            int i = Sel();
            if (i < 0) return;
            using (var cd = new ColorDialog { Color = fore ? rules[i].Fore : rules[i].Back, FullOpen = true })
            {
                if (cd.ShowDialog(this) != DialogResult.OK) return;
                if (fore) rules[i].Fore = cd.Color; else rules[i].Back = cd.Color;
                list.Items[i].ForeColor = rules[i].Fore;
                list.Items[i].BackColor = rules[i].Back;
            }
        }
    }
}
