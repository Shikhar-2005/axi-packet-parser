// The record that the parser produces for every frame.
package packet_parser_pkg;

  localparam logic [15:0] ETHERTYPE_IPV4 = 16'h0800;
  localparam logic [15:0] ETHERTYPE_VLAN = 16'h8100;
  localparam logic [7:0]  PROTO_TCP      = 8'd6;
  localparam logic [7:0]  PROTO_UDP      = 8'd17;

  typedef struct packed {
    logic truncated;        // the frame ended before the data its headers promise
    logic bad_ip_header;    // wrong version, header length or total length
    logic bad_ip_checksum;  // IPv4 header checksum does not add up
    logic bad_l4_header;    // impossible TCP header length or UDP length
  } errors_t;

  // Fields of a header that is absent or unusable are zero.
  typedef struct packed {
    // Frame
    logic [15:0] frame_len;       // bytes received, stops counting at 65535
    logic        has_vlan;
    logic        has_ipv4;
    logic        has_tcp;
    logic        has_udp;
    errors_t     errors;
    // Ethernet
    logic [47:0] dst_mac;
    logic [47:0] src_mac;
    logic [15:0] vlan_tci;
    logic [15:0] ethertype;       // the type after the VLAN tag, if there is one
    // IPv4
    logic [3:0]  ip_ihl;          // header length in 32-bit words
    logic [7:0]  ip_tos;
    logic [15:0] ip_total_len;
    logic [15:0] ip_id;
    logic [2:0]  ip_flags;
    logic [12:0] ip_frag_offset;
    logic [7:0]  ip_ttl;
    logic [7:0]  ip_protocol;
    logic [15:0] ip_checksum;
    logic [31:0] ip_src;
    logic [31:0] ip_dst;
    // TCP and UDP
    logic [15:0] src_port;
    logic [15:0] dst_port;
    logic [15:0] l4_checksum;
    logic [15:0] udp_len;
    logic [31:0] tcp_seq;
    logic [31:0] tcp_ack;
    logic [3:0]  tcp_data_offset; // header length in 32-bit words
    logic [7:0]  tcp_flags;       // CWR ECE URG ACK PSH RST SYN FIN
    logic [15:0] tcp_window;
    logic [15:0] tcp_urgent;
    // TCP or UDP payload
    logic [15:0] payload_offset;  // position of the first payload byte in the frame
    logic [15:0] payload_len;
  } pkt_hdr_t;

endpackage
