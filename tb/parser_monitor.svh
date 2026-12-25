// Rebuilds each frame from the pins and pairs it with the record it produced.
class parser_monitor extends uvm_monitor;
  `uvm_component_utils(parser_monitor)

  virtual parser_if               vif;
  uvm_analysis_port #(frame_item) done_ap;
  int unsigned                    accepted;
  int unsigned                    completed;
  int unsigned                    stalled_cycles;  // the input had to wait
  int unsigned                    back_to_back;    // a frame began right after another
  int unsigned                    resets;
  protected frame_item            partial;
  protected frame_item            in_flight[$];

  function new(string name, uvm_component parent);
    super.new(name, parent);
  endfunction

  virtual function void build_phase(uvm_phase phase);
    super.build_phase(phase);
    done_ap = new("done_ap", this);
    if (!uvm_config_db#(virtual parser_if)::get(this, "", "vif", vif))
      `uvm_fatal("NOVIF", "virtual interface not set")
  endfunction

  virtual task run_phase(uvm_phase phase);
    frame_item f;
    bit        in_reset, just_ended;
    forever begin
      // Sample just before the rising edge, after all inputs have settled.
      @(negedge vif.clk);
      #4;
      if (vif.rst_n !== 1'b1) begin
        // A reset drops everything that has not come out yet.
        if (!in_reset) resets++;
        in_reset = 1'b1;
        accepted -= in_flight.size();
        in_flight.delete();
        partial    = null;
        just_ended = 1'b0;
        continue;
      end
      in_reset = 1'b0;

      if (vif.hdr_valid && vif.hdr_ready) begin
        if (in_flight.size() == 0) begin
          `uvm_error("MON", "record without a frame")
        end else begin
          f     = in_flight.pop_front();
          f.hdr = vif.hdr;
          completed++;
          done_ap.write(f);
        end
      end

      if (vif.tvalid && !vif.tready) stalled_cycles++;
      if (vif.tvalid && vif.tready) begin
        if (partial == null) begin
          partial = frame_item::type_id::create("partial");
          if (just_ended) back_to_back++;
        end
        for (int i = 0; i < 4; i++)
          if (vif.tkeep[i]) partial.data.push_back(vif.tdata[8*i+:8]);
        if (vif.tlast) begin
          accepted++;
          in_flight.push_back(partial);
          partial = null;
        end
        just_ended = vif.tlast;
      end else if (!vif.tvalid) begin
        just_ended = 1'b0;
      end
    end
  endtask

  virtual function void check_phase(uvm_phase phase);
    if (in_flight.size() != 0)
      `uvm_error("MON", $sformatf("%0d frame(s) never got a record", in_flight.size()))
  endfunction
endclass
