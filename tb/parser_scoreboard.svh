// Parses each frame again, byte by byte, and compares the whole record.
// The model walks through the frame in order, as the standards describe it,
// and shares no code or structure with the design.
class parser_scoreboard extends uvm_subscriber #(frame_item);
  `uvm_component_utils(parser_scoreboard)

  int unsigned checked;
  int unsigned mismatches;

  function new(string name, uvm_component parent);
    super.new(name, parent);
  endfunction

  static function longint unsigned field(ref byte unsigned data[$], input int at, input int bytes);
    longint unsigned v = 0;
    for (int i = 0; i < bytes; i++) v = v * 256 + longint'(data[at + i]);
    return v;
  endfunction

  static function pkt_hdr_t predict(frame_item f);
    pkt_hdr_t h    = '0;
    int       size = f.data.size();
    int       at   = 14;
    int       head, total, rest, sum, l4, n;

    h.frame_len = (size > 65535) ? 16'hFFFF : 16'(size);
    if (size > 65535) size = 65535;
    if (size < 14) begin
      h.errors.truncated = 1'b1;
      return h;
    end
    h.dst_mac   = 48'(field(f.data, 0, 6));
    h.src_mac   = 48'(field(f.data, 6, 6));
    h.ethertype = 16'(field(f.data, 12, 2));
    if (h.ethertype == 16'h8100) begin
      if (size < 18) begin
        h.errors.truncated = 1'b1;
        return h;
      end
      h.has_vlan  = 1'b1;
      h.vlan_tci  = 16'(field(f.data, 14, 2));
      h.ethertype = 16'(field(f.data, 16, 2));
      at          = 18;
    end
    if (h.ethertype != 16'h0800) return h;

    if (size - at < 20) begin
      h.errors.truncated = 1'b1;
      return h;
    end
    head  = int'(f.data[at] % 16) * 4;
    total = int'(field(f.data, at + 2, 2));
    if (f.data[at] / 16 != 4 || head < 20 || total < head) begin
      h.errors.bad_ip_header = 1'b1;
      return h;
    end
    if (size - at < head) begin
      h.errors.truncated = 1'b1;
      return h;
    end

    h.has_ipv4       = 1'b1;
    h.ip_ihl         = 4'(head / 4);
    h.ip_tos         = f.data[at + 1];
    h.ip_total_len   = 16'(total);
    h.ip_id          = 16'(field(f.data, at + 4, 2));
    h.ip_flags       = 3'(field(f.data, at + 6, 2) / 8192);
    h.ip_frag_offset = 13'(field(f.data, at + 6, 2) % 8192);
    h.ip_ttl         = f.data[at + 8];
    h.ip_protocol    = f.data[at + 9];
    h.ip_checksum    = 16'(field(f.data, at + 10, 2));
    h.ip_src         = 32'(field(f.data, at + 12, 4));
    h.ip_dst         = 32'(field(f.data, at + 16, 4));

    // Correct checksum: the one's complement of the sum of all other half words.
    sum = 0;
    for (int i = 0; i < head; i += 2)
      if (i != 10) begin
        sum += int'(field(f.data, at + i, 2));
        if (sum > 65535) sum -= 65535;
      end
    // 0000 and FFFF both mean zero in one's complement arithmetic.
    h.errors.bad_ip_checksum = ((sum + int'(h.ip_checksum)) % 65535 != 0);

    if (total > size - at) h.errors.truncated = 1'b1;
    if (h.ip_frag_offset != 0) return h;

    l4   = at + head;
    rest = total - head;
    case (h.ip_protocol)
      8'd6: begin
        if (rest < 20) begin
          h.errors.bad_l4_header = 1'b1;
          return h;
        end
        if (size - l4 < 20) return h;
        n = int'(f.data[l4 + 12] / 16) * 4;
        if (n < 20 || n > rest) begin
          h.errors.bad_l4_header = 1'b1;
          return h;
        end
        if (size - l4 < n) return h;
        h.has_tcp         = 1'b1;
        h.src_port        = 16'(field(f.data, l4, 2));
        h.dst_port        = 16'(field(f.data, l4 + 2, 2));
        h.tcp_seq         = 32'(field(f.data, l4 + 4, 4));
        h.tcp_ack         = 32'(field(f.data, l4 + 8, 4));
        h.tcp_data_offset = 4'(n / 4);
        h.tcp_flags       = f.data[l4 + 13];
        h.tcp_window      = 16'(field(f.data, l4 + 14, 2));
        h.l4_checksum     = 16'(field(f.data, l4 + 16, 2));
        h.tcp_urgent      = 16'(field(f.data, l4 + 18, 2));
        h.payload_offset  = 16'(l4 + n);
        h.payload_len     = 16'(rest - n);
      end
      8'd17: begin
        if (rest < 8) begin
          h.errors.bad_l4_header = 1'b1;
          return h;
        end
        if (size - l4 < 8) return h;
        n = int'(field(f.data, l4 + 4, 2));
        if (n < 8 || (n > rest && !h.ip_flags[0])) begin
          h.errors.bad_l4_header = 1'b1;
          return h;
        end
        h.has_udp        = 1'b1;
        h.src_port       = 16'(field(f.data, l4, 2));
        h.dst_port       = 16'(field(f.data, l4 + 2, 2));
        h.udp_len        = 16'(n);
        h.l4_checksum    = 16'(field(f.data, l4 + 6, 2));
        h.payload_offset = 16'(l4 + 8);
        h.payload_len    = 16'(((n > rest) ? rest : n) - 8);
      end
      default: ;
    endcase
    return h;
  endfunction

  virtual function void write(frame_item t);
    pkt_hdr_t want = predict(t);
    checked++;
    if (t.hdr !== want) begin
      mismatches++;
      if (mismatches <= 5)
        `uvm_error("SCB", $sformatf("%s\n  got  %p\n  want %p", t.convert2string(), t.hdr, want))
      else
        `uvm_error("SCB", "another mismatch")
    end
  endfunction

  virtual function void check_phase(uvm_phase phase);
    if (checked == 0) `uvm_error("SCB", "nothing was checked")
  endfunction

  virtual function void report_phase(uvm_phase phase);
    `uvm_info("SCB", $sformatf("%0d frames checked, %0d mismatches", checked, mismatches), UVM_LOW)
  endfunction
endclass
