// Functional coverage, counted by hand so that it works in every simulator.
class parser_coverage extends uvm_subscriber #(frame_item);
  `uvm_component_utils(parser_coverage)

  bit                    required;  // set by tests that must reach 100%
  protected int unsigned hits[string];

  function new(string name, uvm_component parent);
    super.new(name, parent);
  endfunction

  virtual function void build_phase(uvm_phase phase);
    string names[$] = '{"tcp", "udp", "other protocol", "other ethertype", "vlan", "no vlan",
                        "truncated", "bad ip header", "bad ip checksum", "bad l4 header",
                        "first fragment", "later fragment", "udp in first fragment",
                        "no payload", "padding after the ip packet", "tcp with vlan and ip options",
                        "longest headers", "tcp truncated in payload", "two errors at once",
                        "tcp options run past the ip packet"};
    super.build_phase(phase);
    void'(uvm_config_db#(bit)::get(this, "", "coverage_required", required));
    foreach (names[i]) hits[names[i]] = 0;
    for (int i = 5; i < 16; i++) hits[$sformatf("ip header of %0d words", i)] = 0;
    for (int i = 5; i < 16; i++) hits[$sformatf("tcp header of %0d words", i)] = 0;
    for (int i = 0; i < 4; i++) hits[$sformatf("frame length %% 4 = %0d", i)] = 0;
  endfunction

  protected function void hit(string bin, bit condition = 1'b1);
    if (!hits.exists(bin)) `uvm_error("COV", {"unexpected bin: ", bin})
    else if (condition) hits[bin]++;
  endfunction

  // At least 20 bytes of TCP header fit in the IP packet, but not all of it.
  protected function bit tcp_options_too_long(frame_item t);
    int l4   = (t.hdr.has_vlan ? 18 : 14) + 4 * int'(t.hdr.ip_ihl);
    int rest = int'(t.hdr.ip_total_len) - 4 * int'(t.hdr.ip_ihl);
    if (!t.hdr.has_ipv4 || t.hdr.ip_protocol != 6 || t.hdr.ip_frag_offset != 0) return 1'b0;
    if (rest < 20 || t.data.size() < l4 + 20) return 1'b0;
    return 4 * int'(t.data[l4 + 12] / 16) > rest;
  endfunction

  virtual function void write(frame_item t);
    pkt_hdr_t h     = t.hdr;
    int       ip_at = h.has_vlan ? 18 : 14;
    bit       ip    = h.has_ipv4;
    hit("tcp", h.has_tcp);
    hit("udp", h.has_udp);
    hit("other protocol", ip && !(h.ip_protocol inside {8'd6, 8'd17}));
    hit("other ethertype", h.frame_len >= 14 && !(h.ethertype inside {16'h0800, 16'h8100}));
    hit("vlan", h.has_vlan);
    hit("no vlan", !h.has_vlan);
    hit("truncated", h.errors.truncated);
    hit("bad ip header", h.errors.bad_ip_header);
    hit("bad ip checksum", h.errors.bad_ip_checksum);
    hit("bad l4 header", h.errors.bad_l4_header);
    hit("first fragment", ip && h.ip_flags[0] && h.ip_frag_offset == 0);
    hit("later fragment", ip && h.ip_frag_offset != 0);
    hit("udp in first fragment", h.has_udp && h.ip_flags[0]);
    hit("no payload", (h.has_tcp || h.has_udp) && h.payload_len == 0);
    hit("padding after the ip packet", ip && int'(h.frame_len) > ip_at + int'(h.ip_total_len));
    hit("tcp with vlan and ip options", h.has_tcp && h.has_vlan && h.ip_ihl > 5);
    hit("longest headers", h.has_tcp && h.has_vlan && h.ip_ihl == 15 && h.tcp_data_offset == 15);
    hit("tcp truncated in payload", h.has_tcp && h.errors.truncated);
    hit("two errors at once", $countones(h.errors) > 1);
    hit("tcp options run past the ip packet", tcp_options_too_long(t));
    if (ip) hit($sformatf("ip header of %0d words", h.ip_ihl));
    if (h.has_tcp) hit($sformatf("tcp header of %0d words", h.tcp_data_offset));
    hit($sformatf("frame length %% 4 = %0d", h.frame_len % 4));
  endfunction

  virtual function void report_phase(uvm_phase phase);
    int unsigned covered = 0;
    foreach (hits[bin]) begin
      if (hits[bin] > 0) covered++;
      else if (required) `uvm_error("COV", {"never tested: ", bin})
    end
    `uvm_info("COV", $sformatf("%0d of %0d coverage bins hit", covered, hits.size()), UVM_LOW)
  endfunction
endclass
