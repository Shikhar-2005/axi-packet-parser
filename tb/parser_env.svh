// Agent (sequencer, driver, monitor) connected to the checkers.
class parser_agent extends uvm_agent;
  `uvm_component_utils(parser_agent)

  uvm_sequencer #(frame_item) sequencer;
  parser_driver               driver;
  parser_monitor              monitor;

  function new(string name, uvm_component parent);
    super.new(name, parent);
  endfunction

  virtual function void build_phase(uvm_phase phase);
    super.build_phase(phase);
    monitor = parser_monitor::type_id::create("monitor", this);
    if (get_is_active() == UVM_ACTIVE) begin
      sequencer = uvm_sequencer#(frame_item)::type_id::create("sequencer", this);
      driver    = parser_driver::type_id::create("driver", this);
    end
  endfunction

  virtual function void connect_phase(uvm_phase phase);
    if (get_is_active() == UVM_ACTIVE)
      driver.seq_item_port.connect(sequencer.seq_item_export);
  endfunction
endclass

class parser_env extends uvm_env;
  `uvm_component_utils(parser_env)

  parser_agent      agent;
  parser_scoreboard scoreboard;
  parser_coverage   coverage;

  function new(string name, uvm_component parent);
    super.new(name, parent);
  endfunction

  virtual function void build_phase(uvm_phase phase);
    super.build_phase(phase);
    agent      = parser_agent::type_id::create("agent", this);
    scoreboard = parser_scoreboard::type_id::create("scoreboard", this);
    coverage   = parser_coverage::type_id::create("coverage", this);
  endfunction

  virtual function void connect_phase(uvm_phase phase);
    agent.monitor.done_ap.connect(scoreboard.analysis_export);
    agent.monitor.done_ap.connect(coverage.analysis_export);
  endfunction
endclass
