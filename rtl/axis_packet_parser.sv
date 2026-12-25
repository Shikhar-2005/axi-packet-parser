// Ethernet / IPv4 / TCP / UDP header parser with a 32-bit AXI4-Stream input.
//
// How it works:
//   1. While a frame arrives, the words that can hold headers are stored, and the
//      IPv4 header checksum is added up on the fly.
//   2. In the cycle after the last word, everything is decoded at once into the
//      output register.
// The next frame may start during step 2, so frames can arrive back to back
// without a gap. The input only stalls when a finished frame is waiting for
// hdr_ready to take the record before it.
//
// Input rules: byte 0 of the frame is s_axis_tdata[7:0]. Every word is full
// except the last, whose valid bytes are the lowest ones (tkeep = 0, 1, 3, 7, F).
// Frames carry no preamble and no frame check sequence.
module axis_packet_parser
  import packet_parser_pkg::*;
(
  input  logic        clk,
  input  logic        rst_n,

  input  logic [31:0] s_axis_tdata,
  input  logic [3:0]  s_axis_tkeep,
  input  logic        s_axis_tvalid,
  output logic        s_axis_tready,
  input  logic        s_axis_tlast,

  output logic        hdr_valid,
  input  logic        hdr_ready,
  output pkt_hdr_t    hdr
);

  // Longest header stack: Ethernet 14 + VLAN 4 + IPv4 60 + TCP 20 = 98 bytes.
  localparam int WORDS = 25;

  // ------------------------------------------------------------------
  // Step 1: receive
  // ------------------------------------------------------------------
  logic [31:0] words [WORDS];  // first byte on the wire in bits 31:24
  logic [4:0]  beat;           // index of the next word, stops at WORDS
  logic [15:0] length;
  logic        vlan;
  logic [3:0]  ihl;
  logic [20:0] sum;            // 30 half words at most, so it cannot overflow
  logic        frame_done;     // a complete frame is waiting to be decoded

  logic        accept, out_free;
  logic [31:0] word;
  logic [2:0]  word_bytes;
  logic        vlan_now;
  logic [3:0]  ihl_now;
  logic [4:0]  ip_word;        // word whose low half starts the IPv4 header
  logic [5:0]  ip_end_word;    // word whose high half ends it
  logic [15:0] add_high, add_low;
  logic [16:0] length_next;

  assign out_free      = !hdr_valid || hdr_ready;
  assign s_axis_tready = !frame_done || out_free;
  assign accept        = s_axis_tvalid && s_axis_tready;

  assign word = {s_axis_tdata[7:0],   s_axis_tdata[15:8],
                 s_axis_tdata[23:16], s_axis_tdata[31:24]};

  always_comb begin
    word_bytes = 3'd0;
    for (int i = 0; i < 4; i++) word_bytes += 3'(s_axis_tkeep[i]);
  end

  // The VLAN tag and the IPv4 header length are needed in the same cycle in
  // which they arrive, so look at the incoming word as well as the stored value.
  assign vlan_now    = (beat == 5'd3) ? (word[31:16] == ETHERTYPE_VLAN) : vlan;
  assign ip_word     = vlan_now ? 5'd4 : 5'd3;
  assign ihl_now     = (beat == ip_word) ? word[11:8] : ihl;
  assign ip_end_word = 6'(ip_word) + 6'(ihl_now);

  assign add_low  = (beat >= ip_word && 6'(beat) <  ip_end_word) ? word[15:0]  : 16'd0;
  assign add_high = (beat >  ip_word && 6'(beat) <= ip_end_word) ? word[31:16] : 16'd0;

  assign length_next = 17'((beat == 5'd0) ? 16'd0 : length) + 17'(word_bytes);

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      beat       <= '0;
      length     <= '0;
      vlan       <= 1'b0;
      ihl        <= '0;
      sum        <= '0;
      frame_done <= 1'b0;
    end else begin
      if (accept) begin
        length <= length_next[16] ? 16'hFFFF : length_next[15:0];
        vlan   <= (beat == 5'd0) ? 1'b0 : vlan_now;
        ihl    <= (beat == 5'd0) ? 4'd0 : ihl_now;
        sum    <= (beat == 5'd0) ? 21'd0 : sum + 21'(add_high) + 21'(add_low);
        if (s_axis_tlast)              beat <= '0;
        else if (beat != 5'(WORDS))    beat <= beat + 5'd1;
      end

      if (accept && s_axis_tlast) frame_done <= 1'b1;
      else if (out_free)          frame_done <= 1'b0;
    end
  end

  // The storage needs no reset: nothing is read beyond the received length.
  always_ff @(posedge clk) begin
    if (accept && beat < 5'(WORDS)) words[beat] <= word;
  end

  // ------------------------------------------------------------------
  // Step 2: decode
  // ------------------------------------------------------------------
  pkt_hdr_t    d;
  logic [4:0]  ip_w, l4_w;                 // first word of each header
  logic [31:0] ip0, ip1, ip2, ip3, ip4, ip5;
  logic [31:0] l40, l41, l42, l43, l44, l45;
  logic [15:0] ip_start, ip_bytes, l4_start, l4_bytes, tcp_bytes;
  logic        is_ip, ip_sane, l4_here, ip_len_fits;
  logic        tcp_sane, udp_sane;
  logic [16:0] folded;

  assign ip_w = vlan ? 5'd4 : 5'd3;
  assign l4_w = ip_w + 5'(ihl);

  // Both headers start in the low half of a word, because every length before
  // them is a multiple of four plus two.
  assign ip0 = words[ip_w];
  assign ip1 = words[ip_w + 5'd1];
  assign ip2 = words[ip_w + 5'd2];
  assign ip3 = words[ip_w + 5'd3];
  assign ip4 = words[ip_w + 5'd4];
  assign ip5 = words[ip_w + 5'd5];
  assign l40 = words[l4_w];
  assign l41 = words[l4_w + 5'd1];
  assign l42 = words[l4_w + 5'd2];
  assign l43 = words[l4_w + 5'd3];
  assign l44 = words[l4_w + 5'd4];
  assign l45 = words[l4_w + 5'd5];

  // The sum of an intact header folds to exactly FFFF. A sum that would need a
  // second fold is always wrong: with at most 30 half words it ends below 001E.
  assign folded = 17'(sum[15:0]) + 17'(sum[20:16]);

  always_comb begin
    d           = '0;
    d.frame_len = length;

    ip_start    = vlan ? 16'd18 : 16'd14;
    ip_bytes    = 16'({ihl, 2'b00});
    l4_start    = ip_start + ip_bytes;
    l4_bytes    = 16'd0;
    tcp_bytes   = 16'd0;
    is_ip       = 1'b0;
    ip_sane     = 1'b0;
    ip_len_fits = 1'b0;
    l4_here     = 1'b0;
    tcp_sane    = 1'b0;
    udp_sane    = 1'b0;

    // Ethernet
    if (length < 16'd14) begin
      d.errors.truncated = 1'b1;
    end else begin
      d.dst_mac = {words[0], words[1][31:16]};
      d.src_mac = {words[1][15:0], words[2]};
      if (!vlan) begin
        d.ethertype = words[3][31:16];
        is_ip       = (d.ethertype == ETHERTYPE_IPV4);
      end else if (length < 16'd18) begin
        d.ethertype        = ETHERTYPE_VLAN;
        d.errors.truncated = 1'b1;
      end else begin
        d.has_vlan  = 1'b1;
        d.vlan_tci  = words[3][15:0];
        d.ethertype = words[4][31:16];
        is_ip       = (d.ethertype == ETHERTYPE_IPV4);
      end
    end

    // IPv4
    if (is_ip) begin
      if (length < ip_start + 16'd20) begin
        d.errors.truncated = 1'b1;
      end else begin
        ip_sane = (ip0[15:12] == 4'd4) && (ihl >= 4'd5) && (ip1[31:16] >= ip_bytes);
        if (!ip_sane)               d.errors.bad_ip_header = 1'b1;
        else if (length < l4_start) d.errors.truncated     = 1'b1;
        else                        d.has_ipv4             = 1'b1;
      end
    end

    if (d.has_ipv4) begin
      d.ip_ihl         = ihl;
      d.ip_tos         = ip0[7:0];
      d.ip_total_len   = ip1[31:16];
      d.ip_id          = ip1[15:0];
      d.ip_flags       = ip2[31:29];
      d.ip_frag_offset = ip2[28:16];
      d.ip_ttl         = ip2[15:8];
      d.ip_protocol    = ip2[7:0];
      d.ip_checksum    = ip3[31:16];
      d.ip_src         = {ip3[15:0], ip4[31:16]};
      d.ip_dst         = {ip4[15:0], ip5[31:16]};

      d.errors.bad_ip_checksum = (folded != 17'h0FFFF);

      ip_len_fits = (d.ip_total_len <= length - ip_start);
      if (!ip_len_fits) d.errors.truncated = 1'b1;

      l4_bytes = d.ip_total_len - ip_bytes;
      l4_here  = (d.ip_frag_offset == 13'd0);  // later fragments have no L4 header
    end

    // TCP
    if (l4_here && d.ip_protocol == PROTO_TCP) begin
      if (l4_bytes < 16'd20) begin
        d.errors.bad_l4_header = 1'b1;
      end else if (length - l4_start >= 16'd20) begin
        tcp_bytes = 16'({l43[15:12], 2'b00});
        tcp_sane  = (l43[15:12] >= 4'd5) && (tcp_bytes <= l4_bytes);
        if (!tcp_sane)                              d.errors.bad_l4_header = 1'b1;
        else if (length - l4_start >= tcp_bytes)    d.has_tcp              = 1'b1;
      end
    end

    if (d.has_tcp) begin
      d.src_port        = l40[15:0];
      d.dst_port        = l41[31:16];
      d.tcp_seq         = {l41[15:0], l42[31:16]};
      d.tcp_ack         = {l42[15:0], l43[31:16]};
      d.tcp_data_offset = l43[15:12];
      d.tcp_flags       = l43[7:0];
      d.tcp_window      = l44[31:16];
      d.l4_checksum     = l44[15:0];
      d.tcp_urgent      = l45[31:16];
      d.payload_offset  = l4_start + tcp_bytes;
      d.payload_len     = l4_bytes - tcp_bytes;
    end

    // UDP. The first fragment of a longer datagram holds less than udp_len.
    if (l4_here && d.ip_protocol == PROTO_UDP) begin
      if (l4_bytes < 16'd8) begin
        d.errors.bad_l4_header = 1'b1;
      end else if (length - l4_start >= 16'd8) begin
        udp_sane = (l41[15:0] >= 16'd8) && (l41[15:0] <= l4_bytes || d.ip_flags[0]);
        if (!udp_sane) d.errors.bad_l4_header = 1'b1;
        else           d.has_udp              = 1'b1;
      end
    end

    if (d.has_udp) begin
      d.src_port       = l40[15:0];
      d.dst_port       = l41[31:16];
      d.udp_len        = l41[15:0];
      d.l4_checksum    = l42[31:16];
      d.payload_offset = l4_start + 16'd8;
      d.payload_len    = ((d.udp_len < l4_bytes) ? d.udp_len : l4_bytes) - 16'd8;
    end
  end

  always_ff @(posedge clk or negedge rst_n) begin
    if (!rst_n) begin
      hdr_valid <= 1'b0;
      hdr       <= '0;
    end else if (out_free) begin
      hdr_valid <= frame_done;
      if (frame_done) hdr <= d;
    end
  end

endmodule
