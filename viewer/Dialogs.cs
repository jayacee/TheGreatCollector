// Dialogs.cs - Follow Stream, Statistics (Record Hierarchy, Conversations, Processes, Process Tree),
// Go To Record and the Display Filter Reference.
using System;
using System.Collections;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Text;
using System.Windows.Forms;

namespace TgcViewer
{
    static class Ui
    {
        public static ListView List(params object[] cols)
        {
            var lv = new ListView { Dock = DockStyle.Fill, View = View.Details, FullRowSelect = true, GridLines = false, HideSelection = false, MultiSelect = false };
            for (int i = 0; i < cols.Length; i += 2) lv.Columns.Add((string)cols[i], (int)cols[i + 1]);
            typeof(ListView).GetProperty("DoubleBuffered", System.Reflection.BindingFlags.Instance | System.Reflection.BindingFlags.NonPublic).SetValue(lv, true, null);
            var sorter = new ColumnSorter();
            lv.ListViewItemSorter = sorter;
            lv.ColumnClick += (s, e) =>
            {
                sorter.Descending = sorter.Column == e.Column ? !sorter.Descending : true;
                sorter.Column = e.Column;
                lv.Sort();
            };
            return lv;
        }

        sealed class ColumnSorter : IComparer
        {
            public int Column = -1;
            public bool Descending;
            public int Compare(object x, object y)
            {
                if (Column < 0) return 0;
                var a = (ListViewItem)x; var b = (ListViewItem)y;
                string sa = Column < a.SubItems.Count ? a.SubItems[Column].Text : "", sb = Column < b.SubItems.Count ? b.SubItems[Column].Text : "";
                double da, db;
                int c = double.TryParse(sa.Replace(",", "").TrimEnd('%'), NumberStyles.Float, CultureInfo.InvariantCulture, out da) &&
                        double.TryParse(sb.Replace(",", "").TrimEnd('%'), NumberStyles.Float, CultureInfo.InvariantCulture, out db)
                        ? da.CompareTo(db) : string.Compare(sa, sb, StringComparison.OrdinalIgnoreCase);
                return Descending ? -c : c;
            }
        }

        public static Form Dialog(string title, int w, int h)
        {
            return new Form { Text = title, Size = new Size(w, h), StartPosition = FormStartPosition.CenterParent, ShowIcon = false, MinimizeBox = false, KeyPreview = true };
        }

        public static string N(long v) => v.ToString("N0", CultureInfo.InvariantCulture);

        public static Dictionary<string, string> Parse(Rec r)
        {
            var d = new Dictionary<string, string>(StringComparer.Ordinal);
            try { foreach (var p in FlatJson.Parse(r.Raw)) d[p.Key] = p.Value; } catch (FormatException) { }
            return d;
        }
        public static string G(Dictionary<string, string> d, string k) { string v; return d.TryGetValue(k, out v) ? v : ""; }
    }

    // ===================================================================== Follow Stream
    sealed class FollowStreamForm : Form
    {
        sealed class Chunk { public bool Inbound; public byte[] Data; public long No; public long Offset; public long OpLength; }
        readonly List<Chunk> chunks = new List<Chunk>();
        readonly RichTextBox text = new RichTextBox { Dock = DockStyle.Fill, ReadOnly = true, Font = new Font("Consolas", 9.5f), WordWrap = true, BorderStyle = BorderStyle.None, BackColor = Color.White };
        readonly ComboBox mode = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 120 };
        static readonly Color OutFore = Color.FromArgb(127, 0, 0), OutBack = Color.FromArgb(251, 237, 237);
        static readonly Color InFore = Color.FromArgb(0, 0, 127), InBack = Color.FromArgb(237, 237, 251);

        /// <summary>A network flow (packet content for pid + flow id, or the UDP tuple when the id is 0)
        /// or a file (all content captured for one path).</summary>
        public FollowStreamForm(IReadOnlyList<Rec> records, Rec seed, Action<string> applyFilter)
        {
            var sd = Ui.Parse(seed);
            bool network = seed.Src == "packet" || seed.Type.StartsWith("net_", StringComparison.Ordinal);
            string title, filter;
            long inBytes = 0, outBytes = 0;
            if (network)
            {
                string flow = Ui.G(sd, "flow_id") != "" ? Ui.G(sd, "flow_id") : Ui.G(sd, "object_key");
                string la = Ui.G(sd, "laddr"), lp = Ui.G(sd, "lport"), ra = Ui.G(sd, "raddr"), rp = Ui.G(sd, "rport");
                bool byTuple = flow == "" || flow == "0";
                foreach (var r in records)
                {
                    if (r.Src != "packet" || r.Pid != seed.Pid) continue;
                    var d = Ui.Parse(r);
                    bool same = byTuple ? Ui.G(d, "laddr") == la && Ui.G(d, "lport") == lp && Ui.G(d, "raddr") == ra && Ui.G(d, "rport") == rp
                                        : Ui.G(d, "object_key") == flow;
                    if (!same) continue;
                    var c = new Chunk { Inbound = Ui.G(d, "method") == "packet_in", Data = Fmt.B64(Ui.G(d, "data_b64")), No = r.No };
                    long.TryParse(Ui.G(d, "offset"), out c.Offset);
                    long.TryParse(Ui.G(d, "op_len"), out c.OpLength);
                    chunks.Add(c);
                    if (c.Inbound) inBytes += c.OpLength; else outBytes += c.OpLength;
                }
                title = string.Format("{0}:{1} ↔ {2}:{3}  ({4}, pid {5})", la, lp, ra, rp, seed.Proto, seed.Pid);
                filter = byTuple ? string.Format("pid == {0} && laddr == {1} && lport == {2} && raddr == {3} && rport == {4}", seed.Pid, DisplayFilter.Quote(la), lp, DisplayFilter.Quote(ra), rp)
                                 : string.Format("pid == {0} && (flow_id == {1} || object_key == {1})", seed.Pid, flow);
            }
            else
            {
                string path = Ui.G(sd, "path");
                foreach (var r in records)
                {
                    if (r.Type != "content" || r.Dest != path) continue;
                    var d = Ui.Parse(r);
                    var data = Fmt.B64(Ui.G(d, "data_b64"));
                    if (data.Length == 0) continue;
                    var c = new Chunk { Inbound = Ui.G(d, "method") == "read_reread", Data = data, No = r.No };
                    long.TryParse(Ui.G(d, "offset"), out c.Offset);
                    c.OpLength = data.Length;
                    chunks.Add(c);
                    if (c.Inbound) inBytes += data.Length; else outBytes += data.Length;
                }
                title = path;
                filter = "content && path == " + DisplayFilter.Quote(path);
            }

            Text = "Follow Stream — " + title;
            Size = new Size(980, 680);
            StartPosition = FormStartPosition.CenterParent;
            ShowIcon = false;
            var top = new Label
            {
                Dock = DockStyle.Top, Height = 44, Padding = new Padding(8, 6, 8, 0),
                Text = network
                    ? string.Format("{0}\r\nOutbound (red): {1} bytes   Inbound (blue): {2} bytes   {3} captured chunks (payload is capped per packet and per flow)", title, Ui.N(outBytes), Ui.N(inBytes), chunks.Count)
                    : string.Format("{0}\r\nWritten (red): {1} bytes   Read (blue): {2} bytes   {3} captured ranges", title, Ui.N(outBytes), Ui.N(inBytes), chunks.Count),
            };
            var bottom = new FlowLayoutPanel { Dock = DockStyle.Bottom, Height = 40, Padding = new Padding(6), FlowDirection = FlowDirection.LeftToRight };
            bottom.Controls.Add(new Label { Text = "Show as", AutoSize = true, Margin = new Padding(3, 8, 3, 3) });
            mode.Items.AddRange(new object[] { "ASCII", "Hex dump" });
            mode.SelectedIndex = 0;
            mode.SelectedIndexChanged += (s, e) => Render();
            bottom.Controls.Add(mode);
            var filterOut = new Button { Text = "Filter Out This Stream", AutoSize = true };
            filterOut.Click += (s, e) => { applyFilter("!(" + filter + ")"); Close(); };
            var save = new Button { Text = "Save as...", AutoSize = true };
            save.Click += (s, e) =>
            {
                using (var d = new SaveFileDialog { Filter = "Raw bytes (*.bin)|*.bin|Text (*.txt)|*.txt", FileName = "stream.bin" })
                {
                    if (d.ShowDialog(this) != DialogResult.OK) return;
                    if (d.FilterIndex == 2) File.WriteAllText(d.FileName, text.Text);
                    else using (var f = File.Create(d.FileName)) foreach (var c in chunks) f.Write(c.Data, 0, c.Data.Length);
                }
            };
            var close = new Button { Text = "Close", AutoSize = true };
            close.Click += (s, e) => Close();
            bottom.Controls.AddRange(new Control[] { filterOut, save, close });
            Controls.Add(text);
            Controls.Add(top);
            Controls.Add(bottom);
            CancelButton = close;
            applyFilter(filter);                       // like Wireshark: following also filters the list
            Render();
        }

        void Render()
        {
            text.SuspendLayout();
            text.Clear();
            if (chunks.Count == 0) { text.Text = "No payload was captured for this stream (loopback traffic is not visible to packet capture; file content may be off for this process)."; return; }
            foreach (var c in chunks)
            {
                text.SelectionStart = text.TextLength;
                text.SelectionColor = c.Inbound ? InFore : OutFore;
                text.SelectionBackColor = c.Inbound ? InBack : OutBack;
                if (mode.SelectedIndex == 0)
                {
                    var sb = new StringBuilder(c.Data.Length + 2);
                    foreach (byte b in c.Data) sb.Append(b == 10 || b == 13 || b == 9 || (b >= 0x20 && b < 0x7f) ? (char)b : '.');
                    if (c.OpLength > c.Data.Length) sb.Append(" [+" + (c.OpLength - c.Data.Length) + " bytes not captured]");
                    text.AppendText(sb.ToString() + "\n");
                }
                else
                {
                    var sb = new StringBuilder();
                    for (int i = 0; i < c.Data.Length; i += 16)
                    {
                        sb.Append((c.Offset + i).ToString("x8")).Append("  ");
                        for (int k = 0; k < 16; k++) sb.Append(i + k < c.Data.Length ? c.Data[i + k].ToString("x2") + " " : "   ");
                        sb.Append(' ');
                        for (int k = 0; k < 16 && i + k < c.Data.Length; k++) { byte b = c.Data[i + k]; sb.Append(b >= 0x20 && b < 0x7f ? (char)b : '.'); }
                        sb.Append('\n');
                    }
                    text.AppendText(sb.ToString());
                }
            }
            text.SelectionStart = 0;
            text.ScrollToCaret();
            text.ResumeLayout();
        }
    }

    // ===================================================================== Statistics
    static class Statistics
    {
        static void AddFilterMenu(ListView lv, Func<ListViewItem, string> filterFor, Action<string> apply, Form owner)
        {
            var ctx = new ContextMenuStrip();
            ctx.Items.Add("Apply as Filter", null, (s, e) => { if (lv.SelectedItems.Count == 1) { string f = filterFor(lv.SelectedItems[0]); if (f != null) { apply(f); owner.Close(); } } });
            ctx.Items.Add("Apply as Filter (exclude)", null, (s, e) => { if (lv.SelectedItems.Count == 1) { string f = filterFor(lv.SelectedItems[0]); if (f != null) { apply("!(" + f + ")"); owner.Close(); } } });
            ctx.Items.Add("Copy row", null, (s, e) =>
            {
                if (lv.SelectedItems.Count == 1)
                    Clipboard.SetText(string.Join("\t", lv.SelectedItems[0].SubItems.Cast<ListViewItem.ListViewSubItem>().Select(x => x.Text)));
            });
            lv.ContextMenuStrip = ctx;
            lv.DoubleClick += (s, e) => { if (lv.SelectedItems.Count == 1) { string f = filterFor(lv.SelectedItems[0]); if (f != null) { apply(f); owner.Close(); } } };
        }

        static Form Host(string title, Control content, string hint)
        {
            var f = Ui.Dialog(title, 1100, 640);
            f.Controls.Add(content);
            f.Controls.Add(new Label { Dock = DockStyle.Bottom, Height = 24, Padding = new Padding(6, 4, 0, 0), Text = hint, ForeColor = SystemColors.GrayText });
            f.KeyDown += (s, e) => { if (e.KeyCode == Keys.Escape) f.Close(); };
            return f;
        }

        /// <summary>Statistics > Record Hierarchy: counts per protocol and record type.</summary>
        public static Form Hierarchy(IReadOnlyList<Rec> recs, Action<string> apply)
        {
            var lv = Ui.List("Protocol / type", 300, "Records", 110, "Percent", 90, "Data bytes", 120, "Alerts", 80, "Failures", 90);
            var byProto = new Dictionary<string, Dictionary<string, long[]>>();
            foreach (var r in recs)
            {
                string p = r.Proto ?? "?";
                if (!byProto.TryGetValue(p, out var types)) byProto[p] = types = new Dictionary<string, long[]>();
                if (!types.TryGetValue(r.Type ?? "?", out var c)) types[r.Type ?? "?"] = c = new long[4];
                c[0]++; c[1] += r.Length; if (r.Alert) c[2]++; if (r.Failed) c[3]++;
            }
            double total = Math.Max(1, recs.Count);
            lv.ListViewItemSorter = null;                        // keep the hierarchy order
            foreach (var p in byProto.OrderByDescending(x => x.Value.Values.Sum(v => v[0])))
            {
                long n = p.Value.Values.Sum(v => v[0]);
                lv.Items.Add(new ListViewItem(new[] { p.Key, Ui.N(n), (n * 100 / total).ToString("0.0", CultureInfo.InvariantCulture) + "%",
                    Ui.N(p.Value.Values.Sum(v => v[1])), Ui.N(p.Value.Values.Sum(v => v[2])), Ui.N(p.Value.Values.Sum(v => v[3])) })
                { Font = new Font(lv.Font, FontStyle.Bold), Tag = p.Key.ToLowerInvariant() });
                foreach (var t in p.Value.OrderByDescending(x => x.Value[0]))
                    lv.Items.Add(new ListViewItem(new[] { "    " + t.Key, Ui.N(t.Value[0]), (t.Value[0] * 100 / total).ToString("0.0", CultureInfo.InvariantCulture) + "%",
                        Ui.N(t.Value[1]), Ui.N(t.Value[2]), Ui.N(t.Value[3]) }) { Tag = "type == " + t.Key });
            }
            var f = Host("Record Hierarchy", lv, "Double-click a row to filter on it.");
            AddFilterMenu(lv, it =>
            {
                string tag = (string)it.Tag;
                return Array.IndexOf(RecFields.Protocols, tag) >= 0 ? tag : tag.StartsWith("type", StringComparison.Ordinal) ? tag : "protocol == " + DisplayFilter.Quote(it.Text);
            }, apply, f);
            return f;
        }

        sealed class Conv
        {
            public uint Pid; public string Proto, A, B, Key, Filter; public long Records, AtoB, BtoA, PktOut, PktIn, Payload, First, Last;
        }

        /// <summary>Statistics > Conversations: one row per TCP flow or UDP endpoint pair.</summary>
        public static Form Conversations(IReadOnlyList<Rec> recs, ProcessNames names, Action<string> apply, Action<Rec> follow)
        {
            var map = new Dictionary<string, Conv>();
            var seeds = new Dictionary<string, Rec>();
            foreach (var r in recs)
            {
                if (r.Src != "packet" && !(r.Type != null && r.Type.StartsWith("net_", StringComparison.Ordinal))) continue;
                var d = Ui.Parse(r);
                string flow = Ui.G(d, "flow_id") != "" ? Ui.G(d, "flow_id") : Ui.G(d, "object_key");
                string la = Ui.G(d, "laddr") + ":" + Ui.G(d, "lport"), ra = Ui.G(d, "raddr") + ":" + Ui.G(d, "rport");
                bool udp = Ui.G(d, "proto") == "17";
                string key = !udp && flow != "" && flow != "0" ? "t|" + r.Pid + "|" + flow : "u|" + r.Pid + "|" + la + "|" + ra;
                if (!map.TryGetValue(key, out var c))
                {
                    map[key] = c = new Conv { Pid = r.Pid, Proto = udp ? "UDP" : "TCP", A = la, B = ra, Key = key, First = r.Ts };
                    c.Filter = key[0] == 't' ? string.Format("pid == {0} && (flow_id == {1} || object_key == {1})", r.Pid, flow)
                             : string.Format("pid == {0} && laddr == {1} && lport == {2} && raddr == {3} && rport == {4}", r.Pid,
                                 DisplayFilter.Quote(Ui.G(d, "laddr")), Ui.G(d, "lport"), DisplayFilter.Quote(Ui.G(d, "raddr")), Ui.G(d, "rport"));
                }
                c.Records++;
                c.Last = r.Ts;
                long n;
                if (r.Type == "net_flow_end")
                {
                    if (long.TryParse(Ui.G(d, "bytes_sent"), out n)) c.AtoB = n;
                    if (long.TryParse(Ui.G(d, "bytes_recv"), out n)) c.BtoA = n;
                }
                else if (r.Type == "net_data" && long.TryParse(Ui.G(d, "indicated"), out n))
                {
                    if (Ui.G(d, "direction") == "recv") c.BtoA += n; else c.AtoB += n;
                }
                else if (r.Src == "packet")
                {
                    c.Payload += r.Length;
                    if (long.TryParse(Ui.G(d, "op_len"), out n)) { if (Ui.G(d, "method") == "packet_in") c.PktIn += n; else c.PktOut += n; }
                    if (r.Proto != "TCP" && r.Proto != "UDP") c.Proto = r.Proto;
                    if (!seeds.ContainsKey(key)) seeds[key] = r;
                }
                else if (!seeds.ContainsKey(key)) seeds[key] = r;
            }
            var lv = Ui.List("Address A", 190, "Address B", 190, "Protocol", 70, "Process", 150, "PID", 60, "Records", 70,
                             "Bytes A→B", 100, "Bytes B→A", 100, "Payload captured", 110, "Start", 110, "Duration (s)", 90);
            long firstTs = recs.Count > 0 ? recs[0].Ts : 0;
            foreach (var c in map.Values.OrderBy(x => x.First))
                lv.Items.Add(new ListViewItem(new[] { c.A, c.B, c.Proto, names.Name(c.Pid), c.Pid.ToString(CultureInfo.InvariantCulture), Ui.N(c.Records),
                    Ui.N(Math.Max(c.AtoB, c.PktOut)), Ui.N(Math.Max(c.BtoA, c.PktIn)), Ui.N(c.Payload), Fmt.Time(c.First, TimeFormat.SinceStart, firstTs, 0),
                    ((c.Last - c.First) / 1e7).ToString("0.000", CultureInfo.InvariantCulture) }) { Tag = c });
            var f = Host("Conversations (" + Ui.N(map.Count) + ")", lv, "A = this machine. Double-click to filter; right-click to follow the stream. Loopback has no captured payload.");
            AddFilterMenu(lv, it => ((Conv)it.Tag).Filter, apply, f);
            lv.ContextMenuStrip.Items.Add("Follow Stream", null, (s, e) =>
            {
                if (lv.SelectedItems.Count != 1) return;
                var c = (Conv)lv.SelectedItems[0].Tag;
                if (seeds.TryGetValue(c.Key, out var seed)) { f.Close(); follow(seed); }
            });
            return f;
        }

        /// <summary>Statistics > Processes: Wireshark's "Endpoints", per process.</summary>
        public static Form Processes(IReadOnlyList<Rec> recs, ProcessNames names, Action<string> apply)
        {
            var map = new Dictionary<uint, long[]>();   // records, file, registry, network, payload, content bytes, alerts, failures, first, last
            foreach (var r in recs)
            {
                if (!map.TryGetValue(r.Pid, out var c)) { map[r.Pid] = c = new long[10]; c[8] = r.Ts; }
                c[0]++;
                if (r.Proto == "FILE") c[1]++;
                else if (r.Proto == "REG") c[2]++;
                else if (r.Src == "packet" || (r.Type != null && r.Type.StartsWith("net_", StringComparison.Ordinal))) c[3]++;
                if (r.Src == "packet") c[4] += r.Length;
                else if (r.Type == "content") c[5] += r.Length;
                if (r.Alert) c[6]++;
                if (r.Failed) c[7]++;
                c[9] = r.Ts;
            }
            var lv = Ui.List("Process", 190, "PID", 60, "Records", 90, "File ops", 80, "Registry ops", 90, "Network", 80,
                             "Net payload B", 100, "File content B", 100, "Alerts", 60, "Failures", 70, "Image", 400);
            foreach (var kv in map.OrderByDescending(x => x.Value[0]))
            {
                var c = kv.Value;
                lv.Items.Add(new ListViewItem(new[] { names.Name(kv.Key), kv.Key.ToString(CultureInfo.InvariantCulture), Ui.N(c[0]), Ui.N(c[1]), Ui.N(c[2]),
                    Ui.N(c[3]), Ui.N(c[4]), Ui.N(c[5]), Ui.N(c[6]), Ui.N(c[7]), names.Image(kv.Key) ?? "" }) { Tag = kv.Key });
            }
            var f = Host("Processes (" + Ui.N(map.Count) + ")", lv, "Double-click a process to show only its records.");
            AddFilterMenu(lv, it => "pid == " + (uint)it.Tag, apply, f);
            return f;
        }

        /// <summary>Statistics > Process Tree: parent/child from process starts and snapshots.</summary>
        public static Form ProcessTree(IReadOnlyList<Rec> recs, ProcessNames names, Action<string> apply)
        {
            var info = new Dictionary<uint, Tuple<uint, long, string, bool>>();   // ppid, create, cmdline, exited
            var counts = new Dictionary<uint, int>();
            foreach (var r in recs)
            {
                counts.TryGetValue(r.Pid, out int n);
                counts[r.Pid] = n + 1;
                if (r.Type == "process_exit" && info.TryGetValue(r.Pid, out var ex)) { info[r.Pid] = Tuple.Create(ex.Item1, ex.Item2, ex.Item3, true); continue; }
                if (r.Type != "process_create" && r.Type != "snap_process") continue;
                var d = Ui.Parse(r);
                uint.TryParse(Ui.G(d, "ppid"), out uint pp);
                long.TryParse(Ui.G(d, "create_time"), out long ct);
                info[r.Pid] = Tuple.Create(pp, ct, Ui.G(d, "cmdline"), false);
            }
            var tree = new TreeView { Dock = DockStyle.Fill, HideSelection = false, ShowNodeToolTips = true, Font = new Font("Segoe UI", 9f) };
            var nodes = new Dictionary<uint, TreeNode>();
            foreach (var kv in info)
            {
                counts.TryGetValue(kv.Key, out int n);
                nodes[kv.Key] = new TreeNode(string.Format("{0} ({1})   {2} records   {3}", names.Name(kv.Key), kv.Key, Ui.N(n), kv.Value.Item3))
                { Tag = kv.Key, ForeColor = kv.Value.Item4 ? Color.Gray : SystemColors.WindowText, ToolTipText = names.Image(kv.Key) };
            }
            foreach (var kv in info.OrderBy(x => x.Value.Item2))
            {
                if (kv.Value.Item1 != kv.Key && info.TryGetValue(kv.Value.Item1, out var parent) && parent.Item2 <= kv.Value.Item2 && kv.Value.Item2 != 0)
                    nodes[kv.Value.Item1].Nodes.Add(nodes[kv.Key]);
                else tree.Nodes.Add(nodes[kv.Key]);
            }
            tree.ExpandAll();
            if (tree.Nodes.Count == 0) tree.Nodes.Add("No process starts or snapshots in these records.");
            var f = Host("Process Tree", tree, "Grey = exited. Double-click a process to show only its records.");
            tree.NodeMouseDoubleClick += (s, e) => { if (e.Node.Tag is uint pid) { apply("pid == " + pid); f.Close(); } };
            return f;
        }
    }

    // ===================================================================== small dialogs
    static class Prompt
    {
        public static string Ask(IWin32Window owner, string title, string label, string initial)
        {
            using (var f = Ui.Dialog(title, 420, 150))
            {
                f.FormBorderStyle = FormBorderStyle.FixedDialog;
                f.MaximizeBox = false;
                var l = new Label { Text = label, Left = 12, Top = 14, AutoSize = true };
                var t = new TextBox { Left = 12, Top = 38, Width = 380, Text = initial };
                var ok = new Button { Text = "OK", Left = 236, Top = 72, Width = 75, DialogResult = DialogResult.OK };
                var cancel = new Button { Text = "Cancel", Left = 317, Top = 72, Width = 75, DialogResult = DialogResult.Cancel };
                f.Controls.AddRange(new Control[] { l, t, ok, cancel });
                f.AcceptButton = ok;
                f.CancelButton = cancel;
                return f.ShowDialog(owner) == DialogResult.OK ? t.Text : null;
            }
        }
    }

    static class FilterReference
    {
        public static Form Create()
        {
            var f = Ui.Dialog("Display Filter Reference", 820, 680);
            var t = new TextBox { Dock = DockStyle.Fill, Multiline = true, ReadOnly = true, ScrollBars = ScrollBars.Vertical, Font = new Font("Consolas", 9.5f), BackColor = Color.White };
            var sb = new StringBuilder();
            sb.AppendLine("DISPLAY FILTERS  (green = valid, red = invalid; press Enter to apply)");
            sb.AppendLine();
            sb.AppendLine("  Protocols / record types (bare word)");
            sb.AppendLine("    " + string.Join(" ", RecFields.Protocols));
            sb.AppendLine("    " + string.Join(" ", RecFields.Types));
            sb.AppendLine();
            sb.AppendLine("  Flags:  alert   failed   marked");
            sb.AppendLine();
            sb.AppendLine("  Comparisons:  ==  !=  >  <  >=  <=   (eq ne gt lt ge le)");
            sb.AppendLine("                contains  (case-insensitive substring)");
            sb.AppendLine("                matches / ~  (case-insensitive regular expression)");
            sb.AppendLine("  Logic:        &&  ||  !   (and or not)   ( )");
            sb.AppendLine("  Values:       numbers (decimal or 0x hex), \"quoted strings\", or bare words");
            sb.AppendLine();
            sb.AppendLine("  Examples");
            sb.AppendLine("    pid == 4256");
            sb.AppendLine("    proc == powershell.exe && file_write");
            sb.AppendLine("    registry && key contains \"\\\\Run\" && class == 1");
            sb.AppendLine("    dns && data contains \"example\"");
            sb.AppendLine("    tls || quic");
            sb.AppendLine("    rport == 443 && !(raddr matches \"^(10|192\\\\.168)\\\\.\")");
            sb.AppendLine("    content && method == write_at_close");
            sb.AppendLine("    path matches \"\\\\.(ps1|vbs|js|hta)$\"");
            sb.AppendLine("    alert || failed");
            sb.AppendLine();
            sb.AppendLine("  Synthetic fields");
            sb.AppendLine("    no  proc  protocol  source  destination  length  info  data (payload as text)");
            sb.AppendLine();
            sb.AppendLine("  All fields");
            int col = 0;
            var line = new StringBuilder("    ");
            foreach (var n in RecFields.AllFieldNames())
            {
                line.Append(n.PadRight(22));
                if (++col % 4 == 0) { sb.AppendLine(line.ToString()); line.Clear().Append("    "); }
            }
            if (line.Length > 4) sb.AppendLine(line.ToString());
            t.Text = sb.ToString();
            t.Select(0, 0);
            f.Controls.Add(t);
            f.KeyDown += (s, e) => { if (e.KeyCode == Keys.Escape) f.Close(); };
            return f;
        }
    }
}
