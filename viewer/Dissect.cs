// Dissect.cs - the details tree for one record (Wireshark's middle pane), small payload dissectors
// (DNS, TLS, HTTP) and the hex/ASCII bytes pane with range highlighting.
using System;
using System.Collections.Generic;
using System.Drawing;
using System.Globalization;
using System.Text;
using System.Windows.Forms;

namespace TgcViewer
{
    /// <summary>What a details-tree node refers to: a filterable field and/or a byte range of Data.</summary>
    sealed class FieldTag
    {
        public string Field, Value;
        public int Offset = -1, Length;
        public FieldTag(string field, string value) { Field = field; Value = value; }
        public FieldTag(int offset, int length) { Offset = offset; Length = length; }
        public string FilterExpr => Field == null ? null : Field + " == " + DisplayFilter.Quote(Value);
    }

    static class Dissector
    {
        static readonly HashSet<string> HeaderKeys = new HashSet<string> { "type", "seq", "src", "ts", "pid", "tid", "flags", "data_b64", "payload_b64" };

        static TreeNode Node(string text, FieldTag tag = null) => new TreeNode(text) { Tag = tag };

        static TreeNode Field(string key, string value, string decoded = null)
        {
            string text = key + ": " + (value.Length > 300 ? value.Substring(0, 300) + "..." : value.Replace("\n", " | "));
            if (!string.IsNullOrEmpty(decoded)) text += "  (" + decoded + ")";
            return Node(text, new FieldTag(key, value));
        }

        /// <summary>Builds the tree; returns the payload bytes for the hex pane.</summary>
        public static byte[] Build(Rec r, ProcessNames names, long firstTs, TreeNodeCollection nodes)
        {
            List<KeyValuePair<string, string>> kv;
            try { kv = FlatJson.Parse(r.Raw); } catch (FormatException) { kv = new List<KeyValuePair<string, string>>(); }
            var d = new Dictionary<string, string>(StringComparer.Ordinal);
            foreach (var p in kv) d[p.Key] = p.Value;
            string Get(string k) { string v; return d.TryGetValue(k, out v) ? v : ""; }
            byte[] data = Fmt.B64(Get("data_b64").Length > 0 ? Get("data_b64") : Get("payload_b64"));   // ETW records carry payload_b64

            // ---- record header
            var rec = Node(string.Format(CultureInfo.InvariantCulture, "Record {0}: {1}, {2} bytes of data ({3})", r.No, r.Type, data.Length, r.Src),
                           new FieldTag("no", r.No.ToString(CultureInfo.InvariantCulture)));
            rec.Nodes.Add(Field("type", r.Type));
            rec.Nodes.Add(Node("Time: " + Fmt.Time(r.Ts, TimeFormat.DateTime, 0, 0), new FieldTag("ts", r.Ts.ToString(CultureInfo.InvariantCulture))));
            rec.Nodes.Add(Node("Time since first record: " + Fmt.Time(r.Ts, TimeFormat.SinceStart, firstTs, 0) + " s"));
            rec.Nodes.Add(Field("seq", Get("seq"), "sensor sequence number; gaps are drops"));
            rec.Nodes.Add(Field("src", r.Src, r.Src == "etw" ? "kernel ETW" : r.Src == "packet" ? "NDIS packet capture" : r.Src == "svc" ? "collector service" : r.Src == "drv" ? "kernel driver" : null));
            var flags = Field("flags", Get("flags"));
            uint fv = Fmt.HexValue(Get("flags"));
            foreach (var f in Fmt.EventFlags)
                flags.Nodes.Add(Node(string.Format("{0} = {1}", ((fv & f.Key) != 0) ? "1" : "0", f.Value)));
            rec.Nodes.Add(flags);
            nodes.Add(rec);

            // ---- process
            string img = names.Image(r.Pid);
            var proc = Node(string.Format(CultureInfo.InvariantCulture, "Process: {0} (pid {1}), thread {2}", names.Name(r.Pid), r.Pid, r.Tid),
                            new FieldTag("pid", r.Pid.ToString(CultureInfo.InvariantCulture)));
            proc.Nodes.Add(Field("pid", r.Pid.ToString(CultureInfo.InvariantCulture)));
            proc.Nodes.Add(Field("tid", r.Tid.ToString(CultureInfo.InvariantCulture)));
            if (img != null) proc.Nodes.Add(Node("Image: " + img, new FieldTag("proc", Fmt.BaseName(img))));
            nodes.Add(proc);

            // ---- operation-specific fields
            var op = Node((r.Proto ?? r.Type) + ": " + r.Info, new FieldTag("type", r.Type));
            int valueType = 0;
            int.TryParse(Get("value_type"), out valueType);
            foreach (var p in kv)
            {
                if (HeaderKeys.Contains(p.Key)) continue;
                op.Nodes.Add(Field(p.Key, p.Value, Decode(r, p.Key, p.Value)));
            }
            nodes.Add(op);

            // ---- script text, one node per line (the field above is cut at 300 characters)
            if (r.Type == "script" && Get("text").Length > 0)
            {
                var lines = Get("text").Replace("\r\n", "\n").Split('\n');
                var st = Node(string.Format(CultureInfo.InvariantCulture, "Script text ({0:N0} characters, {1:N0} lines)", Get("text").Length, lines.Length),
                              new FieldTag("text", Get("text").Length > 200 ? Get("text").Substring(0, 200) : Get("text")));
                for (int i = 0; i < lines.Length && i < 2000; i++)
                    st.Nodes.Add(Node(string.Format(CultureInfo.InvariantCulture, "{0,4}  {1}", i + 1, lines[i].Length > 400 ? lines[i].Substring(0, 400) + "..." : lines[i])));
                if (lines.Length > 2000) st.Nodes.Add(Node("... " + (lines.Length - 2000) + " more lines (Copy Record as JSON for the full text)"));
                nodes.Add(st);
            }

            // ---- data
            if (data.Length > 0)
            {
                var dn = Node(string.Format("Data ({0} bytes{1})", data.Length,
                    (fv & 0x0800) != 0 ? ", read back after the operation" : (fv & 0x1000) != 0 ? ", from packet capture" : ""), new FieldTag(0, data.Length));
                if (r.Type == "registry") dn.Nodes.Add(Node("Value: " + Fmt.RegistryData(data, valueType), new FieldTag(0, data.Length)));
                else if (Fmt.LooksUtf16(data)) dn.Nodes.Add(Node("Text (UTF-16): \"" + Fmt.PrintableUtf16(data, 200) + "\"", new FieldTag(0, data.Length)));
                else dn.Nodes.Add(Node("Text: \"" + Fmt.Printable(data, 200) + "\"", new FieldTag(0, data.Length)));
                nodes.Add(dn);
                long ipProto, lport, rport;
                Fmt.TryNumber(Get("proto"), out ipProto);
                Fmt.TryNumber(Get("lport"), out lport);
                Fmt.TryNumber(Get("rport"), out rport);
                if (r.Src == "packet")
                {
                    var l7 = Dissect(r.Proto, (int)ipProto, data);
                    if (l7 != null) nodes.Add(l7);
                }
            }
            else if ((fv & 0x0040) != 0)
            {
                nodes.Add(Node("Data: unavailable (see flags / result)"));
            }
            return data;
        }

        static string Decode(Rec r, string key, string v)
        {
            long n;
            switch (key)
            {
                case "status": return Fmt.StatusName(v);
                case "class": if (r.Type == "registry" && int.TryParse(v, out int c) && Fmt.RegClass.TryGetValue(c, out string nm)) return nm; break;
                case "value_type": if (int.TryParse(v, out int t) && t >= 0 && t < Fmt.RegTypes.Length) return Fmt.RegTypes[t]; break;
                case "disposition": if (int.TryParse(v, out int di) && di >= 0 && di < 6) return Fmt.Disposition[di]; break;
                case "info": if (r.Type == "file_create" && int.TryParse(v, out int ci) && ci >= 0 && ci < 6) return Fmt.CreateInfo[ci]; break;
                case "reason": if (r.Type == "usn") return Fmt.UsnReasons(Fmt.HexValue(v)); break;
                case "create_time": case "established": case "last_write":
                    if (Fmt.TryNumber(v, out n) && n > 0) return Fmt.Time(n, TimeFormat.DateTime, 0, 0);
                    break;
                case "integrity":
                    switch (Fmt.HexValue(v)) { case 0x1000: return "low"; case 0x2000: return "medium"; case 0x2100: return "medium plus"; case 0x3000: return "high"; case 0x4000: return "system"; }
                    break;
            }
            return null;
        }

        // ------------------------------------------------------------------ payload dissectors
        static TreeNode Dissect(string proto, int ipProto, byte[] d)
        {
            try
            {
                switch (proto)
                {
                    case "DNS": case "MDNS": case "LLMNR": return Dns(proto, d, ipProto == 6 ? 2 : 0);
                    case "TLS": return Tls(d);
                    case "HTTP": return Http(d);
                    case "QUIC":
                        if (d.Length > 0)
                            return Node("QUIC (encrypted): " + ((d[0] & 0x80) != 0 ? "long header" : "short header") + ", first byte 0x" + d[0].ToString("x2"), new FieldTag(0, d.Length));
                        break;
                }
            }
            catch (IndexOutOfRangeException) { }
            catch (ArgumentException) { }
            return null;
        }

        static int U16(byte[] d, int o) => (d[o] << 8) | d[o + 1];

        static TreeNode Dns(string proto, byte[] d, int skip)
        {
            if (d.Length < skip + 12) return null;
            int o = skip;
            int flags = U16(d, o + 2), qd = U16(d, o + 4), an = U16(d, o + 6);
            bool response = (flags & 0x8000) != 0;
            var root = Node(string.Format("{0}: {1}, id 0x{2:x4}", proto == "DNS" ? "Domain Name System" : proto, response ? "response" : "query", U16(d, o)), new FieldTag(o, d.Length - o));
            root.Nodes.Add(Node("Transaction ID: 0x" + U16(d, o).ToString("x4"), new FieldTag(o, 2)));
            root.Nodes.Add(Node(string.Format("Flags: 0x{0:x4} ({1}{2})", flags, response ? "response" : "query",
                response ? ", rcode " + (flags & 0xF) + ((flags & 0xF) == 3 ? " NXDOMAIN" : (flags & 0xF) == 0 ? " no error" : "") : ""), new FieldTag(o + 2, 2)));
            root.Nodes.Add(Node("Questions: " + qd + ", answers: " + an, new FieldTag(o + 4, 8)));
            int p = o + 12;
            for (int q = 0; q < qd && q < 4 && p < d.Length; q++)
            {
                int start = p;
                var name = new StringBuilder();
                while (p < d.Length && d[p] != 0 && (d[p] & 0xC0) == 0)
                {
                    int len = d[p++];
                    if (name.Length > 0) name.Append('.');
                    for (int i = 0; i < len && p < d.Length; i++) name.Append((char)d[p++]);
                }
                p++;                                   // terminating zero
                int qtype = p + 2 <= d.Length ? U16(d, p) : 0;
                p += 4;
                root.Nodes.Add(Node(string.Format("Query: {0}  type {1}", name, qtype == 1 ? "A" : qtype == 28 ? "AAAA" : qtype == 5 ? "CNAME" : qtype == 12 ? "PTR" : qtype == 16 ? "TXT" : qtype == 65 ? "HTTPS" : qtype.ToString()),
                    new FieldTag(start, Math.Min(p, d.Length) - start)));
            }
            root.Expand();
            return root;
        }

        static TreeNode Tls(byte[] d)
        {
            var root = Node("Transport Layer Security", new FieldTag(0, d.Length));
            int o = 0;
            for (int rec = 0; rec < 8 && o + 5 <= d.Length; rec++)
            {
                int type = d[o], len = U16(d, o + 3);
                string tn = type == 20 ? "Change Cipher Spec" : type == 21 ? "Alert" : type == 22 ? "Handshake" : type == 23 ? "Application Data" : "type " + type;
                int avail = Math.Min(len, d.Length - o - 5);
                var rn = Node(string.Format("TLS record: {0}, version 0x{1:x4}, length {2}{3}", tn, U16(d, o + 1), len, avail < len ? " (continues beyond capture)" : ""),
                    new FieldTag(o, 5 + avail));
                if (type == 22 && avail >= 4 && d[o + 5] == 1)                  // ClientHello: find SNI
                {
                    rn.Nodes.Add(Node("Handshake: Client Hello", new FieldTag(o + 5, avail)));
                    string sni = Sni(d, o + 5, avail, out int sniOff, out int sniLen);
                    if (sni != null) rn.Nodes.Add(Node("Server Name Indication: " + sni, new FieldTag(sniOff, sniLen)));
                }
                else if (type == 22 && avail >= 1)
                {
                    int ht = d[o + 5];
                    rn.Nodes.Add(Node("Handshake type " + ht + (ht == 2 ? " (Server Hello)" : ht == 11 ? " (Certificate)" : ht == 16 ? " (Client Key Exchange)" : ""), new FieldTag(o + 5, avail)));
                }
                root.Nodes.Add(rn);
                o += 5 + len;
            }
            root.Expand();
            return root;
        }

        static string Sni(byte[] d, int hs, int avail, out int off, out int len)
        {
            off = len = 0;
            int end = hs + avail;
            int p = hs + 4 + 2 + 32;                          // handshake header, version, random
            if (p >= end) return null;
            p += 1 + d[p];                                    // session id
            if (p + 2 > end) return null;
            p += 2 + U16(d, p);                               // cipher suites
            if (p >= end) return null;
            p += 1 + d[p];                                    // compression
            if (p + 2 > end) return null;
            int extEnd = Math.Min(end, p + 2 + U16(d, p));
            p += 2;
            while (p + 4 <= extEnd)
            {
                int et = U16(d, p), el = U16(d, p + 2);
                if (et == 0 && p + 9 <= extEnd)
                {
                    int nl = U16(d, p + 7);
                    if (p + 9 + nl <= extEnd)
                    {
                        off = p + 9; len = nl;
                        return Encoding.ASCII.GetString(d, p + 9, nl);
                    }
                }
                p += 4 + el;
            }
            return null;
        }

        static TreeNode Http(byte[] d)
        {
            string text = Fmt.Latin1(d);
            int headerEnd = text.IndexOf("\r\n\r\n", StringComparison.Ordinal);
            int end = headerEnd < 0 ? text.Length : headerEnd;
            var lines = text.Substring(0, end).Split(new[] { "\r\n" }, StringSplitOptions.None);
            var root = Node("Hypertext Transfer Protocol: " + lines[0], new FieldTag(0, end));
            int o = 0;
            foreach (var l in lines)
            {
                if (l.Length > 0) root.Nodes.Add(Node(l, new FieldTag(o, l.Length)));
                o += l.Length + 2;
            }
            if (headerEnd >= 0 && headerEnd + 4 < d.Length) root.Nodes.Add(Node("Body: " + (d.Length - headerEnd - 4) + " bytes captured", new FieldTag(headerEnd + 4, d.Length - headerEnd - 4)));
            root.Expand();
            return root;
        }
    }

    /// <summary>Hex + ASCII dump with a highlighted byte range (Wireshark's bottom pane).</summary>
    sealed class HexPane : RichTextBox
    {
        const int Hdr = 6, HexW = 16 * 3, LineLen = Hdr + HexW + 1 + 16 + 1;   // "0000  " + hex + " " + ascii + "\n"
        byte[] data = new byte[0];
        public event Action<int> ByteClicked;

        public HexPane()
        {
            ReadOnly = true;
            WordWrap = false;
            DetectUrls = false;
            BorderStyle = BorderStyle.None;
            BackColor = SystemColors.Window;
            Font = new Font("Consolas", 9.5f);
            HideSelection = false;
            MouseUp += (s, e) =>
            {
                int pos = GetCharIndexFromPosition(e.Location);
                int line = pos / LineLen, col = pos % LineLen;
                int b = -1;
                if (col >= Hdr && col < Hdr + HexW) b = line * 16 + (col - Hdr) / 3;
                else if (col > Hdr + HexW && col < Hdr + HexW + 1 + 16) b = line * 16 + (col - Hdr - HexW - 1);
                if (b >= 0 && b < data.Length) ByteClicked?.Invoke(b);
            };
        }

        public void SetData(byte[] d, string emptyText)
        {
            data = d ?? new byte[0];
            if (data.Length == 0) { Text = emptyText; return; }
            int n = Math.Min(data.Length, 1 << 16);
            var sb = new StringBuilder(n / 16 * LineLen + LineLen);
            for (int line = 0; line * 16 < n; line++)
            {
                sb.Append((line * 16).ToString("x4")).Append("  ");
                for (int i = 0; i < 16; i++)
                {
                    int k = line * 16 + i;
                    sb.Append(k < n ? data[k].ToString("x2") + " " : "   ");
                }
                sb.Append(' ');
                for (int i = 0; i < 16; i++)
                {
                    int k = line * 16 + i;
                    sb.Append(k < n ? (data[k] >= 0x20 && data[k] < 0x7f ? (char)data[k] : '·') : ' ');
                }
                sb.Append('\n');
            }
            Text = sb.ToString();
        }

        public void Highlight(int offset, int length)
        {
            SelectAll();
            SelectionBackColor = BackColor;
            if (offset < 0 || length <= 0 || data.Length == 0) { Select(0, 0); return; }
            int end = Math.Min(offset + length, Math.Min(data.Length, 1 << 16));
            var light = Color.FromArgb(160, 200, 255);
            for (int line = offset / 16; line * 16 < end && line < 4096; line++)
            {
                int a = Math.Max(offset, line * 16) - line * 16, b = Math.Min(end, line * 16 + 16) - line * 16;
                Select(line * LineLen + Hdr + a * 3, (b - a) * 3 - 1);
                SelectionBackColor = light;
                Select(line * LineLen + Hdr + HexW + 1 + a, b - a);
                SelectionBackColor = light;
            }
            Select(Math.Max(0, (offset / 16) * LineLen), 0);
            ScrollToCaret();
        }
    }
}
