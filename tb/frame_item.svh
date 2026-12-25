// One Ethernet frame. The random fields choose its shape; build() then writes the
// bytes. The monitor reuses the class to pass on what it saw on the pins.
class frame_item extends uvm_sequence_item;
  `uvm_object_utils(frame_item)

  typedef enum {ARP, IPV6, ICMP, TCP, UDP} kind_e;
  typedef enum {NONE, VERSION, IHL, TOTAL_SHORT, TOTAL_LONG, DOFF, UDP_LEN, CUT} fault_e;

  rand kind_e           kind;
  rand fault_e          fault;
  rand bit              bad_checksum;  // on its own or together with a fault
  rand bit              vlan;
  rand bit [3:0]        ihl;
  rand bit [3:0]        doff;
  rand int unsigned     payload;
  rand bit              fragment;
  rand bit [12:0]       frag_offset;
  rand bit              more_fragments;
  rand bit              pad;           // pad to the 60-byte Ethernet minimum
  rand int unsigned     cut;           // used by the CUT fault
  int unsigned          gap_pct;       // chance of an idle cycle before each word
  int unsigned          reset_after;   // reset the parser after this many words

  byte unsigned data[$];
  pkt_hdr_t     hdr;

  constraint c_kind {
    kind  dist {TCP := 45, UDP := 35, ICMP := 8, ARP := 6, IPV6 := 6};
    fault dist {NONE := 60, VERSION := 5, IHL := 5, TOTAL_SHORT := 5,
                TOTAL_LONG := 5, DOFF := 5, UDP_LEN := 5, CUT := 5};
    bad_checksum dist {0 := 90, 1 := 10};
  }
  constraint c_shape {
    ihl  dist {4'd5 := 50, [4'd6 : 4'd14] :/ 35, 4'd15 := 15};
    doff dist {4'd5 := 50, [4'd6 : 4'd14] :/ 35, 4'd15 := 15};
    payload dist {0 := 10, [1 : 8] :/ 40, [9 : 100] :/ 40, [101 : 1500] :/ 10};
    fragment dist {0 := 85, 1 := 15};
    frag_offset dist {0 := 40, [1 : 8191] :/ 60};
    cut < 120;
  }

  function new(string name = "frame_item");
    super.new(name);
  endfunction

  protected function void put(int unsigned value, int bytes);
    for (int i = bytes - 1; i >= 0; i--) data.push_back(8'(value >> (8 * i)));
  endfunction

  protected function void put_random(int unsigned bytes);
    repeat (bytes) data.push_back(8'($urandom));
  endfunction

  function void build();
    int unsigned l4_len, total, ip_at, sum, wrong;
    data.delete();
    put_random(12);
    if (vlan) begin
      put(32'h8100, 2);
      put_random(2);
    end

    if (kind == ARP || kind == IPV6) begin
      put((kind == ARP) ? 32'h0806 : 32'h86DD, 2);
      put_random(28 + payload);
    end else begin
      put(32'h0800, 2);
      ip_at = data.size();
      case (kind)
        TCP:     l4_len = 4 * int'(doff) + payload;
        default: l4_len = 8 + payload;
      endcase
      total = 4 * int'(ihl) + l4_len;
      case (fault)
        // Too small for the IP header, or for the header that follows it.
        TOTAL_SHORT: total = $urandom_range(4 * int'(ihl) + ((kind == TCP) ? 4 * int'(doff) : 8) - 1);
        TOTAL_LONG:  total = total + $urandom_range(500, 47);  // more than any padding
        default: ;
      endcase

      put({(fault == VERSION) ? 4'($urandom_range(15, 5)) : 4'd4,
           (fault == IHL) ? 4'($urandom_range(4)) : ihl}, 1);
      put_random(1);
      put(total, 2);
      put_random(2);
      if (fragment) put({1'b0, 1'b0, more_fragments, frag_offset}, 2);
      else          put({1'b0, 1'($urandom), 14'd0}, 2);
      put_random(1);
      put((kind == TCP) ? 6 : (kind == UDP) ? 17 : 1, 1);
      put(0, 2);  // checksum, filled in below
      put_random(8 + 4 * (int'(ihl) - 5));

      sum = 0;
      for (int i = 0; i < 4 * int'(ihl); i += 2)
        sum += {16'd0, data[ip_at + i], data[ip_at + i + 1]};
      while (sum > 32'hFFFF) sum = (sum & 32'hFFFF) + (sum >> 16);
      sum = ~sum & 32'hFFFF;
      if (bad_checksum) begin
        wrong = 1 << $urandom_range(15);
        sum   = sum ^ wrong;
      end
      data[ip_at + 10] = 8'(sum >> 8);
      data[ip_at + 11] = 8'(sum);

      if (kind == TCP) begin
        put_random(12);
        put({(fault == DOFF) ? 4'($urandom_range(4)) : doff, 4'($urandom)}, 1);
        put_random(7 + 4 * (int'(doff) - 5));
      end else begin
        put_random(4);
        put((fault == UDP_LEN) ? ($urandom_range(1) ? $urandom_range(7) : l4_len + 1) : l4_len, 2);
        put_random(2);
      end
      put_random(payload);
    end

    if (pad) while (data.size() < 60) data.push_back(8'h00);
    if (fault == CUT) while (data.size() > cut) void'(data.pop_back());
  endfunction

  virtual function string convert2string();
    string s = $sformatf("%0d bytes:", data.size());
    foreach (data[i]) begin
      if (i == 100) return {s, " ..."};
      s = {s, $sformatf(" %02h", data[i])};
    end
    return s;
  endfunction
endclass
