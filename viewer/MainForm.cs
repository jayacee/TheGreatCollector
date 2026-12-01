// MainForm.cs - TheGreatCollector viewer, laid out and operated like Wireshark:
//
//   menu bar          File Edit View Go Capture Statistics Help
//   main toolbar      start/stop/restart capture, open/save/close/reload, find, go to, first/last,
//                     auto-scroll, pause display, colorize, zoom
//   filter toolbar    saved filters, display filter (green valid / red invalid, history, completion)
//   record list       No. Time Process Source Destination Protocol Length Info (coloring rules)
//   details tree      the selected record as an expandable tree, with decoded fields and dissectors
//   bytes pane        hex + ASCII of the record's payload; selecting a field highlights its bytes
//   status bar        alerts indicator, source, message, Records/Displayed/Marked, new-records indicator
//
// Throughput: parsing and filtering run on a background thread (Pipeline). The list is updated at
// most twice a second, auto-scroll is opt-in and only follows when the view is already at the
// bottom, and Pause freezes the display while records keep being collected.
using System;
using System.Collections.Generic;
using System.ComponentModel;
using System.Diagnostics;
using System.Drawing;
using System.Drawing.Imaging;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Text;
using System.Threading;
using System.Threading.Tasks;
using System.Windows.Forms;

namespace TgcViewer
{
    sealed class MainForm : Form
    {
        // ---- state ----
        readonly Options opts;
        readonly Settings settings = Settings.Load();
        readonly ProcessNames names = new ProcessNames();
        readonly RecFields uiFields;
        readonly List<Rec> all = new List<Rec>();
        List<Rec> view = new List<Rec>();
        LineSource source;
        Pipeline pipeline;
        long firstTs;
        long evicted;
        long alertCount, markedCount;   // maintained incrementally (the status bar updates twice a second)
        long pipelineDropped;           // from pipelines that have finished
        bool waitingMessage;            // stMsg shows "Waiting for records..." and may be cleared
        DisplayFilter filter = DisplayFilter.All;
        int filterVersion;
        volatile int refilterDone, refilterTotal;
        bool refiltering;
        CancellationTokenSource refilterCts;
        int rulesVersion;
        bool paused;
        int shownCount;                 // rows the list shows (frozen while paused)
        bool outputsDone;
        readonly HashSet<string> expanded = new HashSet<string> { "Data", "Domain Name System", "Transport Layer Security", "Hypertext Transfer Protocol" };
        Rec current;

        // ---- controls ----
        readonly MenuStrip menu = new MenuStrip();
        readonly ToolStrip tools = new ToolStrip { GripStyle = ToolStripGripStyle.Hidden, ImageScalingSize = new Size(20, 20), Padding = new Padding(4, 2, 4, 2), RenderMode = ToolStripRenderMode.System };
        readonly Panel filterBar = new Panel { Dock = DockStyle.Top, Height = 30, Padding = new Padding(4, 3, 4, 3) };
        readonly ComboBox filterBox = new ComboBox { Dock = DockStyle.Fill, Font = new Font("Consolas", 10f), DropDownStyle = ComboBoxStyle.DropDown, FlatStyle = FlatStyle.System };
        readonly ToolStripDropDownButton bookmarks = new ToolStripDropDownButton("") { ToolTipText = "Saved display filters", ShowDropDownArrow = false };
        readonly Panel findBar = new Panel { Dock = DockStyle.Top, Height = 32, Padding = new Padding(4, 4, 4, 4), Visible = false };
        readonly ComboBox findMode = new ComboBox { DropDownStyle = ComboBoxStyle.DropDownList, Width = 130 };
        readonly TextBox findText = new TextBox { Width = 400 };
        readonly ListView list = new ListView();
        readonly TreeView details = new TreeView { Dock = DockStyle.Fill, HideSelection = false, BorderStyle = BorderStyle.None, ShowRootLines = true, FullRowSelect = false };
        readonly HexPane hex = new HexPane { Dock = DockStyle.Fill };
        readonly SplitContainer outer = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, SplitterWidth = 5 };
        readonly SplitContainer inner = new SplitContainer { Dock = DockStyle.Fill, Orientation = Orientation.Horizontal, SplitterWidth = 5 };
        readonly Panel welcome = new Panel { Dock = DockStyle.Fill, BackColor = Color.White, Visible = true };
        readonly StatusStrip status = new StatusStrip { SizingGrip = true };
        readonly ToolStripStatusLabel stAlerts = new ToolStripStatusLabel { IsLink = false, ToolTipText = "Alerts in the records: click to show them" };
        readonly ToolStripStatusLabel stSource = new ToolStripStatusLabel("Ready to load or capture") { BorderSides = ToolStripStatusLabelBorderSides.Right };
        readonly ToolStripStatusLabel stMsg = new ToolStripStatusLabel { Spring = true, TextAlign = ContentAlignment.MiddleLeft };
        readonly ToolStripStatusLabel stCounts = new ToolStripStatusLabel { BorderSides = ToolStripStatusLabelBorderSides.Left };
        readonly ToolStripStatusLabel stNew = new ToolStripStatusLabel { IsLink = true, LinkBehavior = LinkBehavior.HoverUnderline, Visible = false };
        readonly System.Windows.Forms.Timer uiTimer = new System.Windows.Forms.Timer { Interval = 500 };
        ToolStripButton tbStart, tbStop, tbRestart, tbAuto, tbPause, tbColor;
        ToolStripMenuItem miAuto, miPause, miColor, miStart, miStop, miRecent;
        readonly Dictionary<TimeFormat, ToolStripMenuItem> timeItems = new Dictionary<TimeFormat, ToolStripMenuItem>();
        readonly Font glyphs = new Font("Segoe MDL2 Assets", 12f);

        static readonly Color FilterOk = Color.FromArgb(175, 255, 175), FilterBad = Color.FromArgb(255, 175, 175);

        public MainForm(Options o)
        {
            opts = o;
            uiFields = new RecFields(names);
            Text = "TgcViewer";
            Size = new Size(1500, 950);
            StartPosition = FormStartPosition.CenterScreen;
            AllowDrop = true;
            KeyPreview = true;
            Font = new Font("Segoe UI", 9f);
            try { Icon = Icon.ExtractAssociatedIcon(Application.ExecutablePath); } catch (ArgumentException) { }

            BuildMenu();
            BuildToolbar();
            BuildFilterBar();
            BuildFindBar();
            BuildList();
            BuildDetails();
            BuildWelcome();
            BuildStatus();

            outer.Panel1.Controls.Add(list);
            outer.Panel1.Controls.Add(welcome);
            inner.Panel1.Controls.Add(details);
            inner.Panel2.Controls.Add(hex);
            outer.Panel2.Controls.Add(inner);

            Controls.Add(outer);
            Controls.Add(findBar);
            Controls.Add(filterBar);
            Controls.Add(tools);
            Controls.Add(menu);
            Controls.Add(status);
            MainMenuStrip = menu;
            ApplyZoom();

            Load += (s, e) =>
            {
                outer.SplitterDistance = (int)(outer.Height * 0.55);
                inner.SplitterDistance = (int)(inner.Height * 0.62);
                FitInfoColumn();
                if (!string.IsNullOrEmpty(opts.Filter)) { filterBox.Text = opts.Filter; ApplyFilter(); }
                if (!string.IsNullOrEmpty(opts.Replay)) StartSource(new ReplaySource(opts.Replay, opts.Rate));
                else if (!string.IsNullOrEmpty(opts.Open)) OpenFile(opts.Open);
                else if (opts.Live) StartLive();
                if (opts.AutoScroll) SetAutoScroll(true);
            };
            DragEnter += (s, e) => e.Effect = e.Data.GetDataPresent(DataFormats.FileDrop) ? DragDropEffects.Copy : DragDropEffects.None;
            DragDrop += (s, e) => { var f = (string[])e.Data.GetData(DataFormats.FileDrop); if (f != null && f.Length > 0) OpenFile(f[0]); };
            uiTimer.Tick += (s, e) => Tick();
            uiTimer.Start();
            UpdateCaptureButtons();
        }

        // ================================================================= construction
        ToolStripMenuItem Mi(string text, Keys keys, Action a, string tip = null)
        {
            var it = new ToolStripMenuItem(text) { ShortcutKeys = keys, ToolTipText = tip };
            if (keys != Keys.None && (keys & Keys.KeyCode) == Keys.OemQuestion) it.ShortcutKeyDisplayString = "Ctrl+/";
            it.Click += (s, e) => a();
            return it;
        }

        void BuildMenu()
        {
            menu.Padding = new Padding(4, 2, 0, 2);
            miRecent = new ToolStripMenuItem("Open &Recent");
            var file = new ToolStripMenuItem("&File");
            file.DropDownItems.AddRange(new ToolStripItem[] {
                Mi("&Open...", Keys.Control | Keys.O, OpenDialog), miRecent,
                Mi("&Close", Keys.Control | Keys.W, CloseCapture),
                new ToolStripSeparator(),
                Mi("&Save All Records As...", Keys.Control | Keys.Shift | Keys.S, () => Export(all, "all records")),
                Mi("&Export Displayed Records...", Keys.None, () => Export(view, "displayed records")),
                Mi("Export &Marked Records...", Keys.None, () => Export(all.Where(r => r.Marked).ToList(), "marked records")),
                new ToolStripSeparator(),
                Mi("&Quit", Keys.Control | Keys.Q, Close) });
            file.DropDownOpening += (s, e) => FillRecent();

            var edit = new ToolStripMenuItem("&Edit");
            edit.DropDownItems.AddRange(new ToolStripItem[] {
                Mi("&Find Record...", Keys.Control | Keys.F, ShowFind),
                Mi("Find Ne&xt", Keys.Control | Keys.N, () => Find(true)),
                Mi("Find Pre&vious", Keys.Control | Keys.B, () => Find(false)),
                new ToolStripSeparator(),
                Mi("&Mark/Unmark Record", Keys.Control | Keys.M, ToggleMark),
                Mi("Mark All &Displayed", Keys.Control | Keys.Shift | Keys.M, () => { foreach (var r in view) if (!r.Marked) { r.Marked = true; markedCount++; } list.Invalidate(); UpdateStatus(); }),
                Mi("&Unmark All Displayed", Keys.Control | Keys.Alt | Keys.M, () => { foreach (var r in view) if (r.Marked) { r.Marked = false; markedCount--; } list.Invalidate(); UpdateStatus(); }),
                Mi("Next Mar&k", Keys.Control | Keys.Shift | Keys.N, () => GoMark(true)),
                Mi("Previous Mar&k", Keys.Control | Keys.Shift | Keys.B, () => GoMark(false)),
                new ToolStripSeparator(),
                Mi("&Copy Record Summary", Keys.Control | Keys.Shift | Keys.C, () => CopyRecord(false)),
                Mi("Copy Record as &JSON", Keys.None, () => CopyRecord(true)) });

            var viewMenu = new ToolStripMenuItem("&View");
            var timeFmt = new ToolStripMenuItem("&Time Display Format");
            foreach (var t in new[] { TimeFormat.SinceStart, TimeFormat.SincePrevious, TimeFormat.TimeOfDay, TimeFormat.DateTime, TimeFormat.UtcDateTime })
            {
                string label = t == TimeFormat.SinceStart ? "Seconds Since Beginning of Capture" : t == TimeFormat.SincePrevious ? "Seconds Since Previous Displayed Record"
                             : t == TimeFormat.TimeOfDay ? "Time of Day" : t == TimeFormat.DateTime ? "Date and Time of Day" : "UTC Date and Time of Day";
                var it = new ToolStripMenuItem(label) { Checked = settings.Time == t };
                var tt = t;
                it.Click += (s, e) => SetTimeFormat(tt);
                timeItems[t] = it;
                timeFmt.DropDownItems.Add(it);
            }
            miColor = Mi("&Colorize Record List", Keys.None, () => SetColorize(!settings.Colorize));
            miAuto = Mi("&Auto Scroll in Live Capture", Keys.None, () => SetAutoScroll(!settings.AutoScroll));
            miPause = Mi("&Pause Display", Keys.Control | Keys.Shift | Keys.P, () => SetPaused(!paused));
            var panes = new ToolStripMenuItem("&Panes");
            panes.DropDownItems.AddRange(new ToolStripItem[] {
                Mi("Record &Details", Keys.None, () => { outer.Panel2Collapsed = false; inner.Panel1Collapsed = !inner.Panel1Collapsed; }),
                Mi("Record &Bytes", Keys.None, () => { outer.Panel2Collapsed = false; inner.Panel2Collapsed = !inner.Panel2Collapsed; }),
                Mi("&Hide Both", Keys.None, () => outer.Panel2Collapsed = !outer.Panel2Collapsed) });
            viewMenu.DropDownItems.AddRange(new ToolStripItem[] {
                Mi("&Main Toolbar", Keys.None, () => tools.Visible = !tools.Visible),
                Mi("&Filter Toolbar", Keys.None, () => filterBar.Visible = !filterBar.Visible),
                Mi("&Status Bar", Keys.None, () => status.Visible = !status.Visible),
                panes, new ToolStripSeparator(), timeFmt, new ToolStripSeparator(),
                Mi("Zoom &In", Keys.Control | Keys.Oemplus, () => Zoom(+1)),
                Mi("Zoom &Out", Keys.Control | Keys.OemMinus, () => Zoom(-1)),
                Mi("&Normal Size", Keys.Control | Keys.D0, () => { settings.Zoom = 9f; ApplyZoom(); }),
                Mi("&Resize Columns", Keys.Control | Keys.Shift | Keys.R, ResizeColumns),
                new ToolStripSeparator(), miColor, Mi("Coloring &Rules...", Keys.None, EditColoringRules),
                new ToolStripSeparator(), miAuto, miPause,
                Mi("&Reload", Keys.F5, Reload),
                new ToolStripSeparator(),
                Mi("&Expand Subtrees", Keys.Control | Keys.Shift | Keys.Right, () => details.SelectedNode?.ExpandAll()),
                Mi("Expand A&ll", Keys.Control | Keys.Right, () => details.ExpandAll()),
                Mi("Collapse &All", Keys.Control | Keys.Left, () => details.CollapseAll()) });

            var go = new ToolStripMenuItem("&Go");
            go.DropDownItems.AddRange(new ToolStripItem[] {
                Mi("&Go to Record...", Keys.Control | Keys.G, GoToDialog),
                Mi("Go to &Linked Record", Keys.Control | Keys.L, GoLinked, "From content to the read/close it belongs to, and back"),
                new ToolStripSeparator(),
                Mi("&Next Record", Keys.Control | Keys.Down, () => Step(+1)),
                Mi("&Previous Record", Keys.Control | Keys.Up, () => Step(-1)),
                Mi("Next Record in &Process", Keys.Control | Keys.OemPeriod, () => StepSame(+1)),
                Mi("Previous Record in P&rocess", Keys.Control | Keys.Oemcomma, () => StepSame(-1)),
                Mi("&First Record", Keys.Control | Keys.Home, () => SelectRow(0)),
                Mi("&Last Record", Keys.Control | Keys.End, () => SelectRow(view.Count - 1)) });

            var capture = new ToolStripMenuItem("&Capture");
            miStart = Mi("&Start (live from the service)", Keys.Control | Keys.E, StartLive);
            miStop = Mi("S&top", Keys.Control | Keys.Shift | Keys.E, StopCapture);
            capture.DropDownItems.AddRange(new ToolStripItem[] {
                miStart, miStop, Mi("&Restart", Keys.Control | Keys.R, () => { if (source != null && source.IsLive) { StopCapture(); StartLive(); } }),
                new ToolStripSeparator(),
                Mi("Restart as &Administrator", Keys.None, RestartElevated, "Live capture needs Administrators or the 'TheGreatCollector Readers' group") });

            var stats = new ToolStripMenuItem("&Statistics");
            stats.DropDownItems.AddRange(new ToolStripItem[] {
                Mi("Record &Hierarchy", Keys.None, () => ShowDialog(Statistics.Hierarchy(view, ApplyFilterText))),
                Mi("&Conversations", Keys.None, () => ShowDialog(Statistics.Conversations(view, names, ApplyFilterText, Follow))),
                Mi("&Processes", Keys.None, () => ShowDialog(Statistics.Processes(view, names, ApplyFilterText))),
                Mi("Process &Tree", Keys.None, () => ShowDialog(Statistics.ProcessTree(all, names, ApplyFilterText))),
                new ToolStripSeparator(),
                Mi("Statistics cover the &displayed records", Keys.None, () => { }) });
            stats.DropDownItems[stats.DropDownItems.Count - 1].Enabled = false;

            var help = new ToolStripMenuItem("&Help");
            help.DropDownItems.AddRange(new ToolStripItem[] {
                Mi("&Display Filter Reference", Keys.F1, () => ShowDialog(FilterReference.Create())),
                Mi("&About TgcViewer", Keys.None, () => MessageBox.Show(this,
                    "TgcViewer — record viewer for TheGreatCollector telemetry.\n\nLayout and keyboard shortcuts follow Wireshark: display filters, coloring rules, " +
                    "follow stream, statistics, marks and go-to navigation.", "About", MessageBoxButtons.OK, MessageBoxIcon.Information)) });

            menu.Items.AddRange(new ToolStripItem[] { file, edit, viewMenu, go, capture, stats, help });
        }

        ToolStripButton Tb(string glyph, string tip, Action a, bool toggle = false)
        {
            var b = new ToolStripButton(glyph) { Font = glyphs, ToolTipText = tip, CheckOnClick = toggle, AutoSize = false, Width = 32, Height = 30 };
            b.Click += (s, e) => a();
            tools.Items.Add(b);
            return b;
        }

        void BuildToolbar()
        {
            tbStart = Tb("", "Start capturing live from the TheGreatCollector service (Ctrl+E)", StartLive);
            tbStop = Tb("", "Stop capturing (Ctrl+Shift+E)", StopCapture);
            tbRestart = Tb("", "Restart the live capture (Ctrl+R)", () => { if (source != null && source.IsLive) { StopCapture(); StartLive(); } });
            tools.Items.Add(new ToolStripSeparator());
            Tb("", "Open a capture file (Ctrl+O)", OpenDialog);
            Tb("", "Save all records as JSON Lines (Ctrl+Shift+S)", () => Export(all, "all records"));
            Tb("", "Close this capture (Ctrl+W)", CloseCapture);
            Tb("", "Reload the file (F5)", Reload);
            tools.Items.Add(new ToolStripSeparator());
            Tb("", "Find a record (Ctrl+F)", ShowFind);
            Tb("", "Go to the previous record (Ctrl+Up)", () => Step(-1));
            Tb("", "Go to the next record (Ctrl+Down)", () => Step(+1));
            Tb("", "Go to record number (Ctrl+G)", GoToDialog);
            Tb("", "Go to the first record (Ctrl+Home)", () => SelectRow(0));
            Tb("", "Go to the last record (Ctrl+End)", () => SelectRow(view.Count - 1));
            tools.Items.Add(new ToolStripSeparator());
            tbAuto = Tb("", "Automatically scroll to the newest record during live capture (only while you are at the bottom)", () => SetAutoScroll(tbAuto.Checked), true);
            tbPause = Tb("", "Pause the display: records keep being collected, the list stops moving (Ctrl+Shift+P)", () => SetPaused(tbPause.Checked), true);
            tbColor = Tb("", "Colorize the record list using the coloring rules", () => SetColorize(tbColor.Checked), true);
            tools.Items.Add(new ToolStripSeparator());
            Tb("", "Zoom in (Ctrl++)", () => Zoom(+1));
            Tb("", "Zoom out (Ctrl+-)", () => Zoom(-1));
            Tb("", "Normal size (Ctrl+0)", () => { settings.Zoom = 9f; ApplyZoom(); });
            Tb("", "Resize columns to fit their content", ResizeColumns);
            tbAuto.Checked = settings.AutoScroll;
            tbColor.Checked = settings.Colorize;
            miAuto.Checked = settings.AutoScroll;
            miColor.Checked = settings.Colorize;
        }

        void BuildFilterBar()
        {
            var left = new ToolStrip { Dock = DockStyle.Left, GripStyle = ToolStripGripStyle.Hidden, AutoSize = true, RenderMode = ToolStripRenderMode.System, Padding = new Padding(0), BackColor = SystemColors.Control };
            bookmarks.Font = glyphs;
            left.Items.Add(bookmarks);
            bookmarks.DropDownOpening += (s, e) => FillBookmarks();
            FillBookmarks();

            // right side: clear / apply / reference, then quick buttons for the first saved filters
            var right = new FlowLayoutPanel { Dock = DockStyle.Right, AutoSize = true, AutoSizeMode = AutoSizeMode.GrowAndShrink, WrapContents = false, Padding = new Padding(2, 0, 0, 0) };
            var tips = new ToolTip();
            Button Flat(string text, bool glyph, string tip, Action a)
            {
                var b = new Button { Text = text, FlatStyle = FlatStyle.Flat, AutoSize = !glyph, Height = 24, Margin = new Padding(1, 0, 1, 0), Cursor = Cursors.Hand };
                if (glyph) { b.Font = new Font("Segoe MDL2 Assets", 10f); b.Width = 28; }
                b.FlatAppearance.BorderSize = 0;
                b.FlatAppearance.MouseOverBackColor = Color.FromArgb(220, 232, 252);
                tips.SetToolTip(b, tip);
                b.Click += (s, e) => a();
                right.Controls.Add(b);
                return b;
            }
            Flat("", true, "Clear the display filter", () => { filterBox.Text = ""; ApplyFilter(); });
            Flat("", true, "Apply this display filter (Enter)", ApplyFilter);
            Flat("", true, "Display filter reference (F1)", () => ShowDialog(FilterReference.Create()));
            foreach (var sf in settings.SavedFilters.Take(4))
            {
                string f = sf.Value;
                Flat(sf.Key, false, sf.Value, () => { filterBox.Text = f; ApplyFilter(); });
            }
            left.CanOverflow = false;

            filterBox.Items.AddRange(settings.FilterHistory.Cast<object>().ToArray());
            filterBox.AutoCompleteMode = AutoCompleteMode.SuggestAppend;
            filterBox.AutoCompleteSource = AutoCompleteSource.CustomSource;
            RefreshCompletion();
            filterBox.TextChanged += (s, e) => ValidateFilterText();
            filterBox.KeyDown += (s, e) =>
            {
                if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; ApplyFilter(); }
                else if (e.KeyCode == Keys.Escape) { e.SuppressKeyPress = true; list.Focus(); }
            };
            filterBox.SelectionChangeCommitted += (s, e) => BeginInvoke((Action)ApplyFilter);

            filterBar.Controls.Add(filterBox);
            filterBar.Controls.Add(left);
            filterBar.Controls.Add(right);
            SetCue(filterBox, "Apply a display filter ... <Ctrl-/>");
            var focusFilter = new ToolStripMenuItem { ShortcutKeys = Keys.Control | Keys.OemQuestion, Visible = false };
            focusFilter.Click += (s, e) => { filterBox.Focus(); filterBox.SelectAll(); };
            menu.Items.Add(focusFilter);
        }

        [System.Runtime.InteropServices.DllImport("user32.dll", CharSet = System.Runtime.InteropServices.CharSet.Unicode)]
        static extern IntPtr SendMessage(IntPtr hWnd, int msg, IntPtr wParam, string lParam);
        static void SetCue(ComboBox cb, string text)
        {
            cb.HandleCreated += (s, e) => SendMessage(cb.Handle, 0x1703 /* CB_SETCUEBANNER */, IntPtr.Zero, text);
        }

        void RefreshCompletion()
        {
            var src = new AutoCompleteStringCollection();
            src.AddRange(RecFields.AllFieldNames().ToArray());
            src.AddRange(RecFields.Protocols);
            src.AddRange(RecFields.Types);
            src.AddRange(settings.FilterHistory.ToArray());
            filterBox.AutoCompleteCustomSource = src;
        }

        void FillBookmarks()
        {
            bookmarks.DropDownItems.Clear();
            var save = new ToolStripMenuItem("Save this filter...") { Font = Font };
            save.Click += (s, e) =>
            {
                string f = filterBox.Text.Trim();
                if (f.Length == 0) return;
                string name = Prompt.Ask(this, "Save Display Filter", "Name for \"" + f + "\":", f.Length > 30 ? f.Substring(0, 30) : f);
                if (string.IsNullOrWhiteSpace(name)) return;
                settings.SavedFilters.Add(new KeyValuePair<string, string>(name.Trim(), f));
                settings.Save();
            };
            var remove = new ToolStripMenuItem("Remove a saved filter") { Font = Font };
            foreach (var sf in settings.SavedFilters.ToList())
            {
                var item = new ToolStripMenuItem(sf.Key) { Font = Font, ToolTipText = sf.Value };
                var captured = sf;
                item.Click += (s, e) => { settings.SavedFilters.Remove(captured); settings.Save(); };
                remove.DropDownItems.Add(item);
            }
            bookmarks.DropDownItems.Add(save);
            bookmarks.DropDownItems.Add(remove);
            bookmarks.DropDownItems.Add(new ToolStripSeparator());
            foreach (var sf in settings.SavedFilters)
            {
                var item = new ToolStripMenuItem(sf.Key + "    " + sf.Value) { Font = Font };
                string f = sf.Value;
                item.Click += (s, e) => { filterBox.Text = f; ApplyFilter(); };
                bookmarks.DropDownItems.Add(item);
            }
        }

        void BuildFindBar()
        {
            findMode.Items.AddRange(new object[] { "Display filter", "String", "Hex value" });
            findMode.SelectedIndex = 1;
            var lbl = new Label { Text = "Find by", AutoSize = true, Margin = new Padding(3, 6, 3, 3) };
            var next = new Button { Text = "Find", AutoSize = true };
            next.Click += (s, e) => Find(true);
            var prev = new Button { Text = "Previous", AutoSize = true };
            prev.Click += (s, e) => Find(false);
            var close = new Button { Text = "Cancel", AutoSize = true };
            close.Click += (s, e) => { findBar.Visible = false; list.Focus(); };
            findText.KeyDown += (s, e) =>
            {
                if (e.KeyCode == Keys.Enter) { e.SuppressKeyPress = true; Find(!e.Shift); }
                else if (e.KeyCode == Keys.Escape) { e.SuppressKeyPress = true; findBar.Visible = false; list.Focus(); }
            };
            var flow = new FlowLayoutPanel { Dock = DockStyle.Fill, WrapContents = false };
            flow.Controls.AddRange(new Control[] { lbl, findMode, findText, next, prev, close });
            findBar.Controls.Add(flow);
        }

        void BuildList()
        {
            list.Dock = DockStyle.Fill;
            list.View = View.Details;
            list.VirtualMode = true;
            list.FullRowSelect = true;
            list.HideSelection = false;
            list.MultiSelect = false;
            list.GridLines = false;
            list.BorderStyle = BorderStyle.None;
            list.HeaderStyle = ColumnHeaderStyle.Nonclickable;
            foreach (var c in new[] { ("No.", 70), ("Time", 110), ("Process", 160), ("Source", 190), ("Destination", 320), ("Protocol", 75), ("Length", 65), ("Info", 600) })
                list.Columns.Add(c.Item1, c.Item2, c.Item1 == "No." || c.Item1 == "Length" ? HorizontalAlignment.Right : HorizontalAlignment.Left);
            typeof(ListView).GetProperty("DoubleBuffered", BindingFlags.Instance | BindingFlags.NonPublic).SetValue(list, true, null);
            list.RetrieveVirtualItem += (s, e) => e.Item = MakeItem(e.ItemIndex);
            list.SelectedIndexChanged += (s, e) => { if (list.SelectedIndices.Count == 1) ShowRecord(Row(list.SelectedIndices[0])); };
            list.Resize += (s, e) => FitInfoColumn();
            list.ColumnWidthChanged += (s, e) => { if (e.ColumnIndex != 7) FitInfoColumn(); };
            list.DoubleClick += (s, e) => { if (current != null && (current.Src == "packet" || current.Type == "content")) Follow(current); };
            list.KeyDown += (s, e) =>
            {
                if (e.KeyCode == Keys.End && e.Modifiers == Keys.None) { e.Handled = true; SelectRow(view.Count - 1); }
                else if (e.KeyCode == Keys.Home && e.Modifiers == Keys.None) { e.Handled = true; SelectRow(0); }
            };
            list.ContextMenuStrip = ListMenu();
        }

        ContextMenuStrip ListMenu()
        {
            var m = new ContextMenuStrip();
            ToolStripMenuItem Filters(string title, bool apply)
            {
                var root = new ToolStripMenuItem(title);
                void Add(string label, Func<Rec, string> expr)
                {
                    var it = new ToolStripMenuItem(label);
                    it.Click += (s, e) => { if (current == null) return; string f = expr(current); if (apply) ApplyFilterText(f); else { filterBox.Text = f; filterBox.Focus(); } };
                    root.DropDownItems.Add(it);
                }
                Add("This process", r => "pid == " + r.Pid);
                Add("This protocol", r => r.Proto.ToLowerInvariant() == "reg" || Array.IndexOf(RecFields.Protocols, r.Proto.ToLowerInvariant()) >= 0 ? r.Proto.ToLowerInvariant() : "protocol == " + DisplayFilter.Quote(r.Proto));
                Add("This record type", r => "type == " + r.Type);
                Add("This destination", r => "destination == " + DisplayFilter.Quote(r.Dest ?? ""));
                Add("This source", r => "source == " + DisplayFilter.Quote(r.Source ?? names.Name(r.Pid)));
                Add("Not this process", r => "!(pid == " + r.Pid + ")");
                Add("Not this record type", r => "!(type == " + r.Type + ")");
                return root;
            }
            var follow = new ToolStripMenuItem("Follow");
            follow.DropDownItems.Add(new ToolStripMenuItem("Network Stream", null, (s, e) => { if (current != null) Follow(current); }) { ShortcutKeys = Keys.Control | Keys.Alt | Keys.Shift | Keys.T });
            follow.DropDownItems.Add(new ToolStripMenuItem("File Content", null, (s, e) => { if (current != null) Follow(current); }));
            follow.DropDownItems.Add(new ToolStripMenuItem("Process (filter)", null, (s, e) => { if (current != null) ApplyFilterText("pid == " + current.Pid); }));
            var copy = new ToolStripMenuItem("Copy");
            copy.DropDownItems.Add(new ToolStripMenuItem("Summary as Text", null, (s, e) => CopyRecord(false)));
            copy.DropDownItems.Add(new ToolStripMenuItem("As JSON", null, (s, e) => CopyRecord(true)));
            copy.DropDownItems.Add(new ToolStripMenuItem("Info", null, (s, e) => { if (current != null) Clipboard.SetText(current.Info ?? ""); }));
            copy.DropDownItems.Add(new ToolStripMenuItem("Destination", null, (s, e) => { if (current != null && !string.IsNullOrEmpty(current.Dest)) Clipboard.SetText(current.Dest); }));
            m.Items.AddRange(new ToolStripItem[] {
                new ToolStripMenuItem("Mark/Unmark Record", null, (s, e) => ToggleMark()) { ShortcutKeyDisplayString = "Ctrl+M" },
                new ToolStripSeparator(),
                Filters("Apply as Filter", true), Filters("Prepare as Filter", false),
                new ToolStripMenuItem("Conversation Filter", null, (s, e) => ConversationFilter()),
                new ToolStripSeparator(), follow,
                new ToolStripMenuItem("Go to Linked Record", null, (s, e) => GoLinked()) { ShortcutKeyDisplayString = "Ctrl+L" },
                new ToolStripSeparator(), copy });
            return m;
        }

        void BuildDetails()
        {
            details.AfterSelect += (s, e) =>
            {
                var t = e.Node?.Tag as FieldTag;
                hex.Highlight(t?.Offset ?? -1, t?.Length ?? 0);
                stMsg.Text = t?.Field != null ? t.FilterExpr : "";
            };
            details.AfterExpand += (s, e) => expanded.Add(Section(e.Node));
            details.AfterCollapse += (s, e) => expanded.Remove(Section(e.Node));
            details.NodeMouseClick += (s, e) => { if (e.Button == MouseButtons.Right) details.SelectedNode = e.Node; };
            hex.ByteClicked += b =>
            {
                TreeNode best = null;
                void Walk(TreeNodeCollection nodes)
                {
                    foreach (TreeNode n in nodes)
                    {
                        if (n.Tag is FieldTag t && t.Offset >= 0 && b >= t.Offset && b < t.Offset + t.Length && (best == null || t.Length <= ((FieldTag)best.Tag).Length)) best = n;
                        Walk(n.Nodes);
                    }
                }
                Walk(details.Nodes);
                if (best != null) { details.SelectedNode = best; best.EnsureVisible(); }
            };
            var m = new ContextMenuStrip();
            void F(string label, Func<string, string> combine, bool apply)
            {
                m.Items.Add(label, null, (s, e) =>
                {
                    string expr = (details.SelectedNode?.Tag as FieldTag)?.FilterExpr;
                    if (expr == null) { stMsg.Text = "This item cannot be used as a filter."; return; }
                    string f = combine(expr);
                    if (apply) ApplyFilterText(f); else { filterBox.Text = f; filterBox.Focus(); }
                });
            }
            string cur() => filterBox.Text.Trim();
            F("Apply as Filter: Selected", x => x, true);
            F("Apply as Filter: Not Selected", x => "!(" + x + ")", true);
            F("Apply as Filter: ...and Selected", x => cur().Length > 0 ? "(" + cur() + ") && " + x : x, true);
            F("Apply as Filter: ...or Selected", x => cur().Length > 0 ? "(" + cur() + ") || " + x : x, true);
            F("Prepare as Filter", x => x, false);
            m.Items.Add(new ToolStripSeparator());
            m.Items.Add("Copy Value", null, (s, e) => { var t = details.SelectedNode?.Tag as FieldTag; if (t?.Value != null) Clipboard.SetText(t.Value); });
            m.Items.Add("Copy Line", null, (s, e) => { if (details.SelectedNode != null) Clipboard.SetText(details.SelectedNode.Text); });
            m.Items.Add("Copy as Filter", null, (s, e) => { var t = details.SelectedNode?.Tag as FieldTag; if (t?.FilterExpr != null) Clipboard.SetText(t.FilterExpr); });
            m.Items.Add(new ToolStripSeparator());
            m.Items.Add("Expand Subtrees", null, (s, e) => details.SelectedNode?.ExpandAll());
            m.Items.Add("Collapse All", null, (s, e) => details.CollapseAll());
            m.Items.Add("Expand All", null, (s, e) => details.ExpandAll());
            details.ContextMenuStrip = m;
        }

        static string Section(TreeNode n)
        {
            string t = n.Text;
            int c = t.IndexOf(':');
            return c > 0 ? t.Substring(0, c) : t;
        }

        void BuildWelcome()
        {
            welcome.Padding = new Padding(40);
            welcome.Resize += (s, e) => LayoutWelcome();
            welcome.VisibleChanged += (s, e) => LayoutWelcome();
            LayoutWelcome();
        }

        void LayoutWelcome()
        {
            welcome.SuspendLayout();
            welcome.Controls.Clear();
            int y = 30;
            Label L(string text, float size, FontStyle style, Color color)
            {
                var l = new Label { Text = text, AutoSize = true, Left = 40, Top = y, Font = new Font("Segoe UI", size, style), ForeColor = color };
                welcome.Controls.Add(l);
                y += l.PreferredHeight + 8;
                return l;
            }
            LinkLabel Link(string text, Action a)
            {
                var l = new LinkLabel { Text = text, AutoSize = true, Left = 56, Top = y, Font = new Font("Segoe UI", 10.5f), LinkBehavior = LinkBehavior.HoverUnderline };
                l.LinkClicked += (s, e) => a();
                welcome.Controls.Add(l);
                y += l.PreferredHeight + 6;
                return l;
            }
            L("Welcome to TgcViewer", 18f, FontStyle.Regular, Color.FromArgb(40, 40, 40));
            y += 6;
            L("Capture", 12f, FontStyle.Bold, Color.FromArgb(60, 60, 60));
            Link("▶  Live from the TheGreatCollector service  (\\\\.\\pipe\\TheGreatCollector)", StartLive);
            y += 10;
            L("Open", 12f, FontStyle.Bold, Color.FromArgb(60, 60, 60));
            Link("Open a capture file...  (or drop a .jsonl file here)", OpenDialog);
            foreach (var f in settings.Recent.Where(File.Exists).Take(8))
            {
                string path = f;
                long size = 0;
                try { size = new FileInfo(f).Length; } catch (IOException) { }
                Link(path + "   (" + (size / 1048576.0).ToString("0.0", CultureInfo.InvariantCulture) + " MB)", () => OpenFile(path));
            }
            y += 10;
            L("Learn", 12f, FontStyle.Bold, Color.FromArgb(60, 60, 60));
            Link("Display filter reference  (F1)", () => ShowDialog(FilterReference.Create()));
            welcome.ResumeLayout();
        }

        void BuildStatus()
        {
            stAlerts.Click += (s, e) => ApplyFilterText("alert");
            stNew.Click += (s, e) => { if (paused) SetPaused(false); SelectRow(view.Count - 1); };
            status.Items.AddRange(new ToolStripItem[] { stAlerts, stSource, stMsg, stNew, stCounts });
        }

        // ================================================================= list rendering
        Rec Row(int i) => i >= 0 && i < view.Count ? view[i] : null;

        ListViewItem MakeItem(int i)
        {
            var r = Row(i);
            if (r == null) return new ListViewItem(new[] { "", "", "", "", "", "", "", "" });
            long prev = i > 0 ? view[i - 1].Ts : 0;
            var it = new ListViewItem(new[] {
                r.No.ToString(CultureInfo.InvariantCulture), Fmt.Time(r.Ts, settings.Time, firstTs, prev),
                r.Pid == 0 ? "—" : names.Name(r.Pid) + " (" + r.Pid.ToString(CultureInfo.InvariantCulture) + ")",
                r.Source ?? names.Name(r.Pid), r.Dest ?? "", r.Proto ?? "", r.Length.ToString(CultureInfo.InvariantCulture), r.Info ?? "" });
            if (r.Marked) { it.BackColor = Color.Black; it.ForeColor = Color.White; }
            else if (settings.Colorize)
            {
                var rule = RuleFor(r);
                if (rule != null) { it.BackColor = rule.Back; it.ForeColor = rule.Fore; }
            }
            return it;
        }

        ColorRule RuleFor(Rec r)
        {
            if (r.ColorVersion != rulesVersion)
            {
                r.ColorIndex = -1;
                uiFields.For(r);
                for (int k = 0; k < settings.Rules.Count; k++)
                {
                    var rule = settings.Rules[k];
                    if (rule.Enabled && rule.Compiled != null && rule.Compiled.Match(uiFields)) { r.ColorIndex = (short)k; break; }
                }
                r.ColorVersion = rulesVersion;
            }
            return r.ColorIndex >= 0 && r.ColorIndex < settings.Rules.Count ? settings.Rules[r.ColorIndex] : null;
        }

        void FitInfoColumn()
        {
            if (list.Columns.Count < 8) return;
            int used = 0;
            for (int i = 0; i < 7; i++) used += list.Columns[i].Width;
            int w = list.ClientSize.Width - used - SystemInformation.VerticalScrollBarWidth - 4;   // never force a horizontal scrollbar
            if (w > 200 && Math.Abs(list.Columns[7].Width - w) > 2) list.Columns[7].Width = w;
        }

        void ResizeColumns()
        {
            // fit columns to the content of the visible rows (header as a minimum)
            int top = list.TopItem?.Index ?? 0, rows = Math.Min(view.Count - top, 60);
            using (var g = list.CreateGraphics())
                for (int c = 0; c < 7; c++)
                {
                    float w = g.MeasureString(list.Columns[c].Text, list.Font).Width + 16;
                    for (int i = top; i < top + rows; i++)
                    {
                        var it = MakeItem(i);
                        w = Math.Max(w, g.MeasureString(it.SubItems[c].Text, list.Font).Width + 12);
                    }
                    list.Columns[c].Width = (int)Math.Min(w, 420);
                }
            FitInfoColumn();
        }

        // ================================================================= sources
        void OpenDialog()
        {
            using (var d = new OpenFileDialog { Filter = "TheGreatCollector telemetry (*.jsonl;*.json;*.txt)|*.jsonl;*.json;*.txt|All files|*.*", Title = "Open Capture File" })
                if (d.ShowDialog(this) == DialogResult.OK) OpenFile(d.FileName);
        }

        void FillRecent()
        {
            miRecent.DropDownItems.Clear();
            foreach (var f in settings.Recent)
            {
                string p = f;
                miRecent.DropDownItems.Add(new ToolStripMenuItem(p, null, (s, e) => OpenFile(p)) { Enabled = File.Exists(p) });
            }
            if (miRecent.DropDownItems.Count == 0) miRecent.DropDownItems.Add(new ToolStripMenuItem("(none)") { Enabled = false });
        }

        void OpenFile(string path)
        {
            if (!File.Exists(path)) { MessageBox.Show(this, "File not found:\n" + path, "Open", MessageBoxButtons.OK, MessageBoxIcon.Warning); return; }
            settings.RememberFile(Path.GetFullPath(path));
            settings.Save();
            StartSource(new FileSource(path));
            Text = Path.GetFileName(path) + " — TgcViewer";
            stSource.Text = path;
        }

        void StartLive()
        {
            string client = LiveSource.FindClient();
            if (client == null)
            {
                using (var d = new OpenFileDialog { Title = "Locate TgcClient.exe", Filter = "TgcClient.exe|TgcClient.exe" })
                {
                    if (d.ShowDialog(this) != DialogResult.OK) return;
                    client = d.FileName;
                }
            }
            if (!StartSource(new LiveSource(client))) return;
            Text = "Capturing from \\\\.\\pipe\\TheGreatCollector — TgcViewer";
            stSource.Text = "● Live: \\\\.\\pipe\\TheGreatCollector";
        }

        bool StartSource(LineSource src)
        {
            StopCapture();
            ClearRecords();
            source = src;
            var factory = new RecordFactory(names);
            pipeline = new Pipeline(src, factory);
            pipeline.SetFilter(filter, filterVersion);
            try { pipeline.Start(); }
            catch (Win32Exception ex) { stMsg.Text = "Could not start: " + ex.Message; source = null; pipeline = null; return false; }
            welcome.Visible = false;
            stSource.Text = src.Describe();
            if (src.IsLive) Text = src.Describe() + " — TgcViewer";
            stMsg.Text = src.IsLive ? "Waiting for records..." : "Loading...";
            waitingMessage = src.IsLive;
            UpdateCaptureButtons();
            return true;
        }

        void StopCapture()
        {
            if (pipeline != null)
            {
                pipeline.Dispose();
                Tick();
                if (pipeline != null) pipelineDropped += Interlocked.Read(ref pipeline.Dropped);
                if (source != null && source.IsLive) stMsg.Text = "Capture stopped.";
            }
            pipeline = null;
            source = null;
            UpdateCaptureButtons();
        }

        void ClearRecords()
        {
            all.Clear();
            names.Clear();
            firstTs = 0;
            evicted = 0;
            alertCount = markedCount = pipelineDropped = 0;
            current = null;
            SwapView(new List<Rec>());             // reset the scroll position too (see SwapView)
            details.Nodes.Clear();
            hex.SetData(null, "");
            UpdateStatus();
        }

        void CloseCapture()
        {
            StopCapture();
            ClearRecords();
            Text = "TgcViewer";
            stSource.Text = "Ready to load or capture";
            stMsg.Text = "";
            welcome.Visible = true;
            LayoutWelcome();
        }

        void Reload()
        {
            if (source is FileSource && settings.Recent.Count > 0) OpenFile(settings.Recent[0]);
        }

        void RestartElevated()
        {
            try
            {
                Process.Start(new ProcessStartInfo(Application.ExecutablePath, "--live") { UseShellExecute = true, Verb = "runas" });
                Close();
            }
            catch (Win32Exception) { stMsg.Text = "Elevation was cancelled."; }
        }

        void UpdateCaptureButtons()
        {
            bool live = source != null && source.IsLive && pipeline != null;
            if (tbStart != null) { tbStart.Enabled = !live; tbStop.Enabled = live; tbRestart.Enabled = live; }
            if (miStart != null) { miStart.Enabled = !live; miStop.Enabled = live; }
        }

        // ================================================================= periodic update
        void Tick()
        {
            if (pipeline != null)
            {
                int taken = 0;
                int oldViewCount = view.Count;
                List<Rec> batch;
                while (taken < 250000 && pipeline.Batches.TryDequeue(out batch))
                {
                    taken += batch.Count;
                    foreach (var r in batch)
                    {
                        if (firstTs == 0) firstTs = r.Ts;
                        all.Add(r);
                        if (r.Alert) alertCount++;
                        if (r.FilterVersion != filterVersion) { r.Pass = filter.Match(uiFields.For(r)); r.FilterVersion = filterVersion; }
                        if (r.Pass && !refiltering) view.Add(r);
                    }
                }
                if (all.Count > settings.Capacity) Evict();
                if (taken > 0 && welcome.Visible) welcome.Visible = false;
                if (source != null && source.Error != null) stMsg.Text = source.Error;
                else if (pipeline.Fault != null) { stMsg.Text = "Some records could not be read (" + pipeline.Fault + "); they were skipped."; pipeline.Fault = null; }
                else if (waitingMessage && taken > 0) { stMsg.Text = ""; waitingMessage = false; }   // never wipe the user's own messages
                if (pipeline != null && pipeline.Drained && pipeline.Batches.IsEmpty)
                {
                    if (source is FileSource) stMsg.Text = string.Format(CultureInfo.InvariantCulture, "Loaded {0:N0} records{1}.", all.Count,
                        pipeline.ParseErrors > 0 ? " (" + pipeline.ParseErrors + " unreadable lines skipped)" : "");
                    else if (source is ReplaySource) stMsg.Text = "Replay finished.";
                    else if (source != null && source.IsLive && source.Error == null) stMsg.Text = "Capture ended (service stopped or the stream failed its integrity check).";
                    pipelineDropped += Interlocked.Read(ref pipeline.Dropped);
                    pipeline = null;
                    UpdateCaptureButtons();
                    RefreshCompletion();                    // field names first seen in this data
                    if (!outputsDone && (opts.Screenshot != null || opts.Report != null || opts.FilterTest != null)) { RefreshList(); outputsDone = true; BeginInvoke((Action)WriteOutputs); }
                }
                if (taken > 0 || view.Count != oldViewCount) RefreshList();
            }
            if (refiltering)
                stMsg.Text = string.Format(CultureInfo.InvariantCulture, "Filtering... {0:0}%", refilterTotal == 0 ? 100 : refilterDone * 100.0 / refilterTotal);
            UpdateStatus();
        }

        /// <summary>Grows the list to the current view. Auto-scroll only follows when the user is
        /// already looking at the last row; otherwise a "new records" link appears.</summary>
        void RefreshList()
        {
            if (paused) return;
            int before = shownCount;
            bool atBottom = before == 0 || IsLastRowVisible(before);
            shownCount = view.Count;
            if (list.VirtualListSize != shownCount) list.VirtualListSize = shownCount;
            if (settings.AutoScroll && atBottom && shownCount > 0 && source != null && source.IsLive)
                list.EnsureVisible(shownCount - 1);
            if (current == null && shownCount > 0 && list.SelectedIndices.Count == 0 && !(source != null && source.IsLive)) SelectRow(0, false);
        }

        bool IsLastRowVisible(int count)
        {
            var top = list.TopItem;
            if (top == null) return true;
            int rowH = Math.Max(1, list.GetItemRect(top.Index).Height);
            int visible = list.ClientSize.Height / rowH;
            return top.Index + visible >= count - 1;
        }

        void Evict()
        {
            int remove = all.Count - settings.Capacity + settings.Capacity / 20;
            long cutoff = all[remove - 1].No;
            for (int i = 0; i < remove; i++) { if (all[i].Alert) alertCount--; if (all[i].Marked) markedCount--; }
            all.RemoveRange(0, remove);
            evicted += remove;
            int k = 0;
            while (k < view.Count && view[k].No <= cutoff) k++;
            if (k > 0)
            {
                int sel = list.SelectedIndices.Count == 1 ? list.SelectedIndices[0] : -1;
                view.RemoveRange(0, k);
                shownCount = Math.Max(0, shownCount - k);
                list.VirtualListSize = shownCount;
                if (sel >= k) SelectRow(sel - k, false);
            }
            if (all.Count > 0) firstTs = all[0].Ts;
        }

        void UpdateStatus()
        {
            long alerts = alertCount;
            long marked = markedCount;
            stAlerts.Text = alerts > 0 ? "⚠ " + alerts.ToString("N0", CultureInfo.InvariantCulture) + " alerts" : "✔ no alerts";
            stAlerts.ForeColor = alerts > 0 ? Color.FromArgb(200, 80, 0) : Color.FromArgb(0, 120, 0);
            double pct = all.Count == 0 ? 0 : view.Count * 100.0 / all.Count;
            long dropped = pipelineDropped + (pipeline != null ? Interlocked.Read(ref pipeline.Dropped) : 0);
            stCounts.Text = string.Format(CultureInfo.InvariantCulture, "Records: {0:N0} · Displayed: {1:N0} ({2:0.0##}%){3}{4}{5}",
                all.Count, view.Count, pct, marked > 0 ? " · Marked: " + marked.ToString("N0", CultureInfo.InvariantCulture) : "",
                evicted > 0 ? " · Evicted (oldest, over " + settings.Capacity.ToString("N0", CultureInfo.InvariantCulture) + "): " + evicted.ToString("N0", CultureInfo.InvariantCulture) : "",
                dropped > 0 ? " · Dropped by viewer (stream too fast): " + dropped.ToString("N0", CultureInfo.InvariantCulture) : "");
            int pending = view.Count - Math.Max(shownCount, 0);
            bool behind = source != null && source.IsLive && !IsLastRowVisible(shownCount) && shownCount > 0;
            if (paused) { stNew.Visible = true; stNew.Text = "⏸ Paused — " + Math.Max(0, pending).ToString("N0", CultureInfo.InvariantCulture) + " new (click to resume)"; }
            else if (behind) { stNew.Visible = true; stNew.Text = "▼ newest records below (End)"; }
            else stNew.Visible = false;
        }

        // ================================================================= filtering
        void ValidateFilterText()
        {
            string t = filterBox.Text.Trim();
            if (t.Length == 0) { filterBox.BackColor = SystemColors.Window; stMsg.Text = ""; return; }
            DisplayFilter f;
            string err;
            bool ok = DisplayFilter.TryCompile(t, out f, out err);
            filterBox.BackColor = ok ? FilterOk : FilterBad;
            if (!refiltering) stMsg.Text = ok ? "" : err;
        }

        void ApplyFilterText(string text)
        {
            filterBox.Text = text;
            ApplyFilter();
        }

        void ApplyFilter()
        {
            string text = filterBox.Text.Trim();
            DisplayFilter f;
            string err;
            if (!DisplayFilter.TryCompile(text, out f, out err))
            {
                filterBox.BackColor = FilterBad;
                stMsg.Text = "Invalid filter: " + err;
                System.Media.SystemSounds.Beep.Play();
                return;
            }
            if (text.Length > 0)
            {
                settings.RememberFilter(text);
                settings.Save();
                filterBox.Items.Clear();
                filterBox.Items.AddRange(settings.FilterHistory.Cast<object>().ToArray());
                filterBox.Text = text;
                filterBox.SelectionStart = text.Length;
            }
            filter = f;
            filterVersion++;
            pipeline?.SetFilter(f, filterVersion);
            Refilter();
        }

        /// <summary>Re-evaluates every record on a background thread; the view is swapped in when
        /// done, keeping the selected record selected if it still matches (like Wireshark).</summary>
        void Refilter()
        {
            refilterCts?.Cancel();
            var cts = refilterCts = new CancellationTokenSource();
            var snapshot = all.ToArray();
            var f = filter;
            int version = filterVersion;
            long keepNo = current?.No ?? -1;
            refiltering = true;
            refilterTotal = snapshot.Length;
            refilterDone = 0;
            Task.Run(() =>
            {
                var fields = new RecFields(names);
                for (int i = 0; i < snapshot.Length; i++)
                {
                    if ((i & 4095) == 0) { if (cts.IsCancellationRequested) return; refilterDone = i; }
                    var r = snapshot[i];
                    r.Pass = f.Match(fields.For(r));
                    r.FilterVersion = version;
                }
                refilterDone = snapshot.Length;
                BeginInvoke((Action)(() =>
                {
                    if (cts.IsCancellationRequested || version != filterVersion) return;
                    var v = new List<Rec>(Math.Min(all.Count, 1 << 20));
                    foreach (var r in all)
                    {
                        if (r.FilterVersion != version) { r.Pass = f.Match(uiFields.For(r)); r.FilterVersion = version; }
                        if (r.Pass) v.Add(r);
                    }
                    refiltering = false;
                    SwapView(v);
                    stMsg.Text = f.IsEmpty ? "" : string.Format(CultureInfo.InvariantCulture, "Filter \"{0}\": {1:N0} of {2:N0} records", f.Text, view.Count, all.Count);
                    int idx = keepNo >= 0 ? IndexOfNo(keepNo) : -1;
                    if (idx >= 0) SelectRow(idx);
                    else
                    {
                        current = null;
                        details.Nodes.Clear();
                        hex.SetData(null, "");
                        if (view.Count > 0 && !(source != null && source.IsLive)) SelectRow(0);
                        else if (view.Count > 0 && settings.AutoScroll && source != null && source.IsLive) list.EnsureVisible(view.Count - 1);
                    }
                    UpdateStatus();
                }));
            });
        }

        /// <summary>Replaces the displayed rows. The list control keeps its scroll position across a
        /// row-count change, so a shorter result would be drawn scrolled past its own end (blank until
        /// the user scrolls). Scroll to the top while the old rows still exist, then resize.</summary>
        void SwapView(List<Rec> v)
        {
            list.SelectedIndices.Clear();
            if (list.VirtualListSize > 0) list.EnsureVisible(0);
            view = v;
            shownCount = v.Count;
            list.VirtualListSize = 0;              // also drops the control's cached rows
            list.VirtualListSize = shownCount;
            if (shownCount > 0 && list.TopItem == null) list.EnsureVisible(0);
            list.Invalidate();
        }

        int IndexOfNo(long no)
        {
            int lo = 0, hi = view.Count - 1;
            while (lo <= hi)
            {
                int mid = (lo + hi) / 2;
                if (view[mid].No == no) return mid;
                if (view[mid].No < no) lo = mid + 1; else hi = mid - 1;
            }
            return -1;
        }

        // ================================================================= selection & details
        void SelectRow(int i, bool focus = true)
        {
            if (i < 0 || i >= shownCount) return;
            list.SelectedIndices.Clear();
            list.SelectedIndices.Add(i);
            list.FocusedItem = list.Items[i];
            list.EnsureVisible(i);
            if (focus && list.CanFocus && !filterBox.Focused) list.Focus();
        }

        void Step(int d)
        {
            int i = list.SelectedIndices.Count == 1 ? list.SelectedIndices[0] : -1;
            SelectRow(Math.Max(0, Math.Min(shownCount - 1, i + d)));
        }

        void StepSame(int d)
        {
            if (current == null) return;
            int i = list.SelectedIndices.Count == 1 ? list.SelectedIndices[0] : 0;
            for (int k = i + d; k >= 0 && k < shownCount; k += d)
                if (view[k].Pid == current.Pid) { SelectRow(k); return; }
            stMsg.Text = "No more records from this process in that direction.";
        }

        void ShowRecord(Rec r)
        {
            current = r;
            details.BeginUpdate();
            details.Nodes.Clear();
            byte[] data = null;
            if (r != null)
            {
                data = Dissector.Build(r, names, firstTs, details.Nodes);
                foreach (TreeNode n in details.Nodes) Restore(n);
                if (details.Nodes.Count > 2 && !expanded.Contains(Section(details.Nodes[2]))) details.Nodes[2].Expand();
            }
            details.EndUpdate();
            if (details.Nodes.Count > 0) details.Nodes[0].EnsureVisible();
            hex.SetData(data, r == null ? "" : "No payload bytes in this record.");
        }

        void Restore(TreeNode n)
        {
            if (expanded.Contains(Section(n))) n.Expand();
            foreach (TreeNode c in n.Nodes) Restore(c);
        }

        void ToggleMark()
        {
            if (current == null) return;
            current.Marked = !current.Marked;
            markedCount += current.Marked ? 1 : -1;
            list.Invalidate();
            UpdateStatus();
        }

        void GoMark(bool forward)
        {
            int i = list.SelectedIndices.Count == 1 ? list.SelectedIndices[0] : (forward ? -1 : shownCount);
            for (int k = i + (forward ? 1 : -1); k >= 0 && k < shownCount; k += forward ? 1 : -1)
                if (view[k].Marked) { SelectRow(k); return; }
            stMsg.Text = "No more marked records in that direction.";
        }

        void GoToDialog()
        {
            string s = Prompt.Ask(this, "Go to Record", "Record number:", current?.No.ToString(CultureInfo.InvariantCulture) ?? "");
            if (s == null) return;
            long no;
            if (!long.TryParse(s.Trim(), out no)) return;
            int idx = IndexOfNo(no);
            if (idx >= 0) SelectRow(idx);
            else stMsg.Text = "Record " + no + " is not displayed (filtered out" + (evicted > 0 ? " or evicted" : "") + ").";
        }

        /// <summary>CONTENT records link to the FILE_READ/FILE_CLEANUP they belong to (ref_seq), and back.</summary>
        void GoLinked()
        {
            if (current == null) return;
            var d = Ui.Parse(current);
            string refSeq = Ui.G(d, "ref_seq"), seq = Ui.G(d, "seq");
            bool toOp = current.Type == "content" && refSeq != "" && refSeq != "0";
            string want = toOp ? refSeq : seq;
            int start = all.IndexOf(current);
            var f = new RecFields(names);
            for (int dist = 1; dist < 400000; dist++)
            {
                foreach (int k in new[] { start - dist, start + dist })
                {
                    if (k < 0 || k >= all.Count) continue;
                    var r = all[k];
                    f.For(r);
                    bool hit = toOp ? f.Get("seq") == want : r.Type == "content" && f.Get("ref_seq") == want;
                    if (!hit) continue;
                    int idx = IndexOfNo(r.No);
                    if (idx >= 0) SelectRow(idx);
                    else stMsg.Text = "The linked record (" + r.No + ") is hidden by the display filter.";
                    return;
                }
                if (start - dist < 0 && start + dist >= all.Count) break;
            }
            stMsg.Text = toOp ? "The operation this content belongs to is not in the records." : "No content record is linked to this record.";
        }

        void ConversationFilter()
        {
            if (current == null) return;
            var d = Ui.Parse(current);
            string flow = Ui.G(d, "flow_id") != "" ? Ui.G(d, "flow_id") : Ui.G(d, "object_key");
            if (current.Src == "packet" || current.Type.StartsWith("net_", StringComparison.Ordinal))
                ApplyFilterText(flow != "" && flow != "0" ? string.Format("pid == {0} && (flow_id == {1} || object_key == {1})", current.Pid, flow)
                    : string.Format("pid == {0} && lport == {1} && rport == {2}", current.Pid, Ui.G(d, "lport"), Ui.G(d, "rport")));
            else if (!string.IsNullOrEmpty(current.Dest)) ApplyFilterText("pid == " + current.Pid + " && destination == " + DisplayFilter.Quote(current.Dest));
        }

        void Follow(Rec r)
        {
            if (r == null) return;
            bool network = r.Src == "packet" || (r.Type != null && r.Type.StartsWith("net_", StringComparison.Ordinal));
            bool file = r.Type == "content" || (r.Proto == "FILE");
            if (!network && !file) { stMsg.Text = "Follow works on network records and file content."; return; }
            if (file && !network && r.Type != "content")
            {
                // from a file operation: follow the content captured for that path
                var match = all.FirstOrDefault(x => x.Type == "content" && x.Dest == r.Dest);
                if (match == null) { stMsg.Text = "No content was captured for " + r.Dest; return; }
                r = match;
            }
            var form = new FollowStreamForm(all, r, ApplyFilterText);
            form.Show(this);
        }

        // ================================================================= find
        void ShowFind()
        {
            findBar.Visible = true;
            findText.Focus();
            findText.SelectAll();
        }

        void Find(bool forward)
        {
            string q = findText.Text;
            if (q.Length == 0) { ShowFind(); return; }
            Func<Rec, bool> pred;
            if (findMode.SelectedIndex == 0)
            {
                DisplayFilter f;
                string err;
                if (!DisplayFilter.TryCompile(q, out f, out err)) { stMsg.Text = "Find: " + err; findText.BackColor = FilterBad; return; }
                findText.BackColor = FilterOk;
                var fields = new RecFields(names);
                pred = r => f.Match(fields.For(r));
            }
            else if (findMode.SelectedIndex == 2)
            {
                var hexq = q.Replace(" ", "").ToLowerInvariant();
                var fields = new RecFields(names);
                pred = r =>
                {
                    string data = fields.For(r).Get("data");
                    if (data == null) return false;
                    var sb = new StringBuilder(data.Length * 2);
                    foreach (char c in data) sb.Append(((int)c).ToString("x2"));
                    return sb.ToString().Contains(hexq);
                };
            }
            else pred = r => (r.Info != null && r.Info.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0) || r.Raw.IndexOf(q, StringComparison.OrdinalIgnoreCase) >= 0;

            int start = list.SelectedIndices.Count == 1 ? list.SelectedIndices[0] : (forward ? -1 : shownCount);
            for (int n = 1; n <= shownCount; n++)
            {
                int k = ((start + (forward ? n : -n)) % shownCount + shownCount) % shownCount;
                if (pred(view[k])) { SelectRow(k, false); stMsg.Text = "Found record " + view[k].No + (n > shownCount - start - 1 && forward ? " (wrapped)" : ""); return; }
            }
            stMsg.Text = "No match for \"" + q + "\" in the displayed records.";
            System.Media.SystemSounds.Beep.Play();
        }

        // ================================================================= view options
        void SetAutoScroll(bool on)
        {
            settings.AutoScroll = on;
            tbAuto.Checked = on;
            miAuto.Checked = on;
            settings.Save();
            if (on && shownCount > 0 && source != null && source.IsLive) list.EnsureVisible(shownCount - 1);
        }

        void SetPaused(bool on)
        {
            paused = on;
            tbPause.Checked = on;
            miPause.Checked = on;
            if (!on) RefreshList();
            UpdateStatus();
        }

        void SetColorize(bool on)
        {
            settings.Colorize = on;
            tbColor.Checked = on;
            miColor.Checked = on;
            settings.Save();
            list.Invalidate();
        }

        void SetTimeFormat(TimeFormat t)
        {
            settings.Time = t;
            foreach (var kv in timeItems) kv.Value.Checked = kv.Key == t;
            settings.Save();
            list.Invalidate();
        }

        void Zoom(int d)
        {
            settings.Zoom = Math.Max(7f, Math.Min(20f, settings.Zoom + d));
            ApplyZoom();
        }

        void ApplyZoom()
        {
            list.Font = new Font("Segoe UI", settings.Zoom);
            details.Font = new Font("Segoe UI", settings.Zoom);
            hex.Font = new Font("Consolas", settings.Zoom + 0.5f);
            settings.Save();
            if (current != null) ShowRecord(current);
        }

        void EditColoringRules()
        {
            using (var f = new ColoringRulesForm(settings.Rules))
            {
                if (f.ShowDialog(this) != DialogResult.OK || f.Result == null) return;
                settings.Rules = f.Result;
                Settings.CompileRules(settings.Rules);
                rulesVersion++;
                settings.Save();
                list.Invalidate();
            }
        }

        void ShowDialog(Form f)
        {
            f.Show(this);
            f.FormClosed += (s, e) => f.Dispose();
        }

        // ================================================================= export / copy
        void Export(IList<Rec> recs, string what)
        {
            if (recs.Count == 0) { stMsg.Text = "Nothing to export."; return; }
            using (var d = new SaveFileDialog { Filter = "JSON Lines (*.jsonl)|*.jsonl", FileName = "capture-" + DateTime.Now.ToString("yyyyMMdd-HHmmss") + ".jsonl", Title = "Export " + what })
            {
                if (d.ShowDialog(this) != DialogResult.OK) return;
                using (var w = new StreamWriter(d.FileName, false, new UTF8Encoding(false)))
                    foreach (var r in recs) w.WriteLine(r.Raw);
                stMsg.Text = string.Format(CultureInfo.InvariantCulture, "Saved {0:N0} {1} to {2}", recs.Count, what, d.FileName);
            }
        }

        void CopyRecord(bool json)
        {
            if (current == null) return;
            var r = current;
            Clipboard.SetText(json ? r.Raw : string.Join("\t", r.No, Fmt.Time(r.Ts, TimeFormat.DateTime, 0, 0), names.Name(r.Pid) + " (" + r.Pid + ")",
                r.Source ?? names.Name(r.Pid), r.Dest, r.Proto, r.Length, r.Info));
        }

        // ================================================================= automation (--report / --screenshot)
        /// <summary>--filter-test: switch between filters the way a user does (scrolled to the bottom of
        /// one result, then apply another) and check that the new result is actually on screen.</summary>
        async Task FilterSwitchTest(string reportPath)
        {
            var sb = new StringBuilder();
            string[][] cases =
            {
                new[] { "", "dns" }, new[] { "dns", "" }, new[] { "registry", "tls" }, new[] { "tls", "registry" },
                new[] { "file", "process_create" }, new[] { "process_create", "file" }, new[] { "", "pid == 999999" }, new[] { "pid == 999999", "dns" },
                new[] { "registry", "registry && class == 1" }, new[] { "snap", "dns || tls" },
            };
            int failures = 0;
            foreach (var c in cases)
            {
                ApplyFilterText(c[0]);
                while (refiltering) await Task.Delay(20);
                await Task.Delay(100);
                if (shownCount > 0) { SelectRow(shownCount - 1, false); list.EnsureVisible(shownCount - 1); }
                await Task.Delay(100);
                if (!opts.KeepSelection) { list.SelectedIndices.Clear(); current = null; }   // live-style: nothing selected
                ApplyFilterText(c[1]);
                while (refiltering) await Task.Delay(20);
                await Task.Delay(150);
                Application.DoEvents();
                int top = list.TopItem?.Index ?? -1;
                int rowH = shownCount > 0 && list.TopItem != null ? Math.Max(1, list.GetItemRect(top).Height) : 1;
                int visibleRows = list.ClientSize.Height / rowH;
                int sel = list.SelectedIndices.Count == 1 ? list.SelectedIndices[0] : -1;
                // what the user must see: the first rows when nothing is selected, otherwise the selection
                bool ok = shownCount == 0
                    || (top >= 0 && (sel >= 0 ? sel >= top && sel < top + visibleRows : top == 0)
                        && !(shownCount <= visibleRows && top != 0));
                if (!ok) failures++;
                sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "{0,-4} \"{1}\" -> \"{2}\": rows {3}, listSize {4}, top {5}, selected {6}, visible rows {7}",
                    ok ? "ok" : "FAIL", c[0], c[1], view.Count, list.VirtualListSize, top, sel, visibleRows));
                if (!ok && opts.Screenshot != null) Shot(this, Path.ChangeExtension(opts.Screenshot, null) + "-fail" + failures + ".png");
            }
            sb.AppendLine(failures == 0 ? "ALL PASSED" : failures + " FAILED");
            File.WriteAllText(reportPath, sb.ToString());
        }

        void WriteOutputs()
        {
            if (opts.FilterTest != null)
            {
                FilterSwitchTest(opts.FilterTest).ContinueWith(t =>
                {
                    if (t.Exception != null) File.WriteAllText(opts.FilterTest, "ERROR " + t.Exception);
                    if (opts.ExitWhenDone) BeginInvoke((Action)Close);
                }, TaskScheduler.FromCurrentSynchronizationContext());
                return;
            }
            try
            {
                if (opts.Report != null) File.WriteAllText(opts.Report, BuildReport(), new UTF8Encoding(false));
                if (opts.Screenshot != null)
                {
                    if (opts.SelectRow >= 0 && view.Count > 0) SelectRow(Math.Min(opts.SelectRow, view.Count - 1));
                    if (opts.ExpandAll) details.ExpandAll();
                    if (opts.HighlightData) foreach (TreeNode n in details.Nodes) if (n.Text.StartsWith("Data", StringComparison.Ordinal) || n.Text.StartsWith("Domain", StringComparison.Ordinal)) { details.SelectedNode = n.Nodes.Count > 0 ? n.Nodes[n.Nodes.Count - 1] : n; }
                    Application.DoEvents();
                    Shot(this, opts.Screenshot);
                    if (opts.Dialog != null)
                    {
                        Form f = null;
                        switch (opts.Dialog)
                        {
                            case "conversations": f = Statistics.Conversations(view, names, _ => { }, _ => { }); break;
                            case "hierarchy": f = Statistics.Hierarchy(view, _ => { }); break;
                            case "processes": f = Statistics.Processes(view, names, _ => { }); break;
                            case "tree": f = Statistics.ProcessTree(all, names, _ => { }); break;
                            case "follow": if (current != null) f = new FollowStreamForm(all, current, _ => { }); break;
                            case "coloring": f = new ColoringRulesForm(settings.Rules); break;
                            case "reference": f = FilterReference.Create(); break;
                        }
                        if (f != null)
                        {
                            f.StartPosition = FormStartPosition.Manual;
                            f.Location = new Point(Left + 60, Top + 60);
                            f.Show(this);
                            Application.DoEvents();
                            Shot(f, Path.ChangeExtension(opts.Screenshot, null) + "-" + opts.Dialog + ".png");
                            f.Close();
                        }
                    }
                }
            }
            catch (Exception ex) { stMsg.Text = "output failed: " + ex.Message; File.AppendAllText(opts.Report ?? opts.Screenshot + ".err.txt", "\nERROR " + ex); }
            if (opts.ExitWhenDone) Close();
        }

        static void Shot(Form f, string path)
        {
            using (var bmp = new Bitmap(f.Width, f.Height))
            {
                f.DrawToBitmap(bmp, new Rectangle(0, 0, f.Width, f.Height));
                bmp.Save(path, ImageFormat.Png);
            }
        }

        string BuildReport()
        {
            var sb = new StringBuilder();
            sb.AppendLine("records " + all.Count + ", displayed " + view.Count + ", parse errors " + (pipeline?.ParseErrors ?? 0) + ", filter \"" + filter.Text + "\"");
            sb.AppendLine("alerts " + all.Count(r => r.Alert) + ", failures " + all.Count(r => r.Failed) + ", process names " + names.Count);
            long heap = GC.GetTotalMemory(true);
            sb.AppendLine(string.Format(CultureInfo.InvariantCulture, "live heap after full GC: {0:N0} MB ({1:N0} bytes per record held); 64-bit process: {2}",
                heap >> 20, all.Count == 0 ? 0 : heap / all.Count, Environment.Is64BitProcess));
            sb.AppendLine("-- protocol column");
            foreach (var g in all.GroupBy(r => r.Proto).OrderByDescending(g => g.Count())) sb.AppendLine(string.Format("  {0,-10} {1,8}", g.Key, g.Count()));
            sb.AppendLine("-- filter checks");
            var tests = new[] {
                "dns", "tls || quic", "registry && class == 1", "process_create", "pid == 4", "alert", "failed", "!registry",
                "content && method == write_at_close", "data contains \"selftest\"", "path matches \"\\\\.dll$\"", "rport >= 1024 && udp",
                "proc == svchost.exe", "file", "net", "type == content && result == duplicate", "(dns) && !(src == packet)", "bogus_word", "pid ==", "path ~ \"[\"",
                "type == script", "ps", "amsi && detected == 1", "text contains \"Invoke\"", "type == dns", "type == dns && failed", "results contains \"93.184\"",
                "task", "action == registered", "agg", "count > 100", "type == aggregate && record_type == registry", "handle_op && api == OpenProcess",
                "rhost contains \"example\"",
            };
            foreach (var t in tests)
            {
                DisplayFilter f;
                string err;
                if (!DisplayFilter.TryCompile(t, out f, out err)) { sb.AppendLine(string.Format("  {0,-45} INVALID: {1}", t, err)); continue; }
                var fields = new RecFields(names);
                sb.AppendLine(string.Format("  {0,-45} {1,8}", t, all.Count(r => f.Match(fields.For(r)))));
            }
            sb.AppendLine("-- first record of each protocol (Source | Destination | Info)");
            foreach (var g in all.GroupBy(r => r.Proto))
            {
                var r = g.First();
                sb.AppendLine(string.Format("  {0,-8} {1} | {2} | {3}", g.Key, r.Source ?? names.Name(r.Pid), Trunc(r.Dest, 60), Trunc(r.Info, 110)));
            }
            sb.AppendLine("-- coloring rules (first match)");
            var counts = new int[settings.Rules.Count + 1];
            foreach (var r in all) { var rule = RuleFor(r); counts[rule == null ? settings.Rules.Count : r.ColorIndex]++; }
            for (int i = 0; i < settings.Rules.Count; i++) sb.AppendLine(string.Format("  {0,-70} {1,8}", settings.Rules[i].Name + (settings.Rules[i].Compiled == null ? " [INVALID FILTER]" : ""), counts[i]));
            sb.AppendLine(string.Format("  {0,-70} {1,8}", "(no rule)", counts[settings.Rules.Count]));
            return sb.ToString();
        }

        static string Trunc(string s, int n) => s == null ? "" : s.Length <= n ? s : s.Substring(0, n) + "...";

        protected override void OnFormClosing(FormClosingEventArgs e)
        {
            refilterCts?.Cancel();
            pipeline?.Dispose();
            settings.Save();
            base.OnFormClosing(e);
        }
    }
}
