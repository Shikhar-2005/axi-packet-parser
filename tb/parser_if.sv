// Signals between the testbench and the parser, plus the handshake rules.
interface parser_if (input logic clk);
  import packet_parser_pkg::*;

  logic        rst_n;

  logic [31:0] tdata;
  logic [3:0]  tkeep;
  logic        tvalid;
  logic        tready;
  logic        tlast;

  logic        hdr_valid;
  logic        hdr_ready;
  pkt_hdr_t    hdr;

  // A record that has not been taken must stay valid and must not change.
  property p_record_held;
    @(posedge clk) disable iff (!rst_n)
      hdr_valid && !hdr_ready |=> hdr_valid && $stable(hdr);
  endproperty
  a_record_held : assert property (p_record_held)
    else $error("record changed or disappeared before it was taken");

  // While records are taken at once, the input must never stall.
  property p_no_stall;
    @(posedge clk) disable iff (!rst_n) hdr_ready |-> tready;
  endproperty
  a_no_stall : assert property (p_no_stall)
    else $error("input stalled although the output was free");

  // The testbench must also follow the rules: a waiting word must not change.
  property p_word_held;
    @(posedge clk) disable iff (!rst_n)
      tvalid && !tready |=> tvalid && $stable(tdata) && $stable(tkeep) && $stable(tlast);
  endproperty
  a_word_held : assert property (p_word_held)
    else $error("testbench changed a word before it was accepted");

endinterface
