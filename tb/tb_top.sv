`timescale 1ns / 1ps

module tb_top;
  import uvm_pkg::*;
  import parser_test_pkg::*;

  logic clk = 1'b0;
  always #5 clk = ~clk;

  parser_if vif (.clk(clk));

  axis_packet_parser dut (
    .clk          (clk),
    .rst_n        (vif.rst_n),
    .s_axis_tdata (vif.tdata),
    .s_axis_tkeep (vif.tkeep),
    .s_axis_tvalid(vif.tvalid),
    .s_axis_tready(vif.tready),
    .s_axis_tlast (vif.tlast),
    .hdr_valid    (vif.hdr_valid),
    .hdr_ready    (vif.hdr_ready),
    .hdr          (vif.hdr)
  );

  initial begin
    uvm_config_db#(virtual parser_if)::set(null, "*", "vif", vif);
    run_test();
  end
endmodule
