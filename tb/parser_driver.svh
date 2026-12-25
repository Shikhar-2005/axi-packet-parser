// Sends frames word by word, and separately decides when records are taken.
// Signals change on the falling edge so they are stable at the rising edge.
class parser_driver extends uvm_driver #(frame_item);
  `uvm_component_utils(parser_driver)

  virtual parser_if vif;
  int unsigned      ready_pct = 100;  // chance per cycle that hdr_ready is high

  function new(string name, uvm_component parent);
    super.new(name, parent);
  endfunction

  virtual function void build_phase(uvm_phase phase);
    super.build_phase(phase);
    if (!uvm_config_db#(virtual parser_if)::get(this, "", "vif", vif))
      `uvm_fatal("NOVIF", "virtual interface not set")
    void'(uvm_config_db#(int unsigned)::get(this, "", "ready_pct", ready_pct));
  endfunction

  virtual task run_phase(uvm_phase phase);
    vif.hdr_ready = 1'b0;
    fork
      drive_frames();
      drive_ready();
    join
  endtask

  task reset_parser();
    vif.tvalid = 1'b0;
    vif.tlast  = 1'b0;
    vif.rst_n  = 1'b0;
    repeat (3) @(negedge vif.clk);
    vif.rst_n = 1'b1;
  endtask

  task drive_frames();
    reset_parser();
    forever begin
      seq_item_port.get_next_item(req);
      send_frame(req);
      seq_item_port.item_done();
    end
  endtask

  // Starts and ends on a falling edge, so frames follow each other without a gap.
  task send_frame(frame_item f);
    int unsigned size  = f.data.size();
    int unsigned words = (size == 0) ? 1 : (size + 3) / 4;
    int unsigned at;
    bit          taken;

    for (int unsigned w = 0; w < words; w++) begin
      while ($urandom_range(99) < f.gap_pct) @(negedge vif.clk);
      vif.tvalid = 1'b1;
      vif.tlast  = (w == words - 1);
      for (int unsigned i = 0; i < 4; i++) begin
        at               = 4 * w + i;
        vif.tkeep[i]     = (at < size);
        // Unused bytes carry noise, to prove that the parser ignores them.
        vif.tdata[8*i+:8] = (at < size) ? f.data[at] : 8'($urandom);
      end
      do begin
        #4 taken = vif.tready;
        @(negedge vif.clk);
      end while (!taken);
      vif.tvalid = 1'b0;
      if (f.reset_after == w + 1) begin
        reset_parser();
        return;
      end
    end
  endtask

  task drive_ready();
    forever begin
      @(negedge vif.clk);
      vif.hdr_ready = ($urandom_range(99) < ready_pct);
    end
  endtask
endclass
