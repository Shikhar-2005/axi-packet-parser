// Base test: runs the sequences, waits for the last record, prints a verdict.
class parser_base_test extends uvm_test;
  `uvm_component_utils(parser_base_test)

  parser_env env;

  function new(string name, uvm_component parent);
    super.new(name, parent);
  endfunction

  virtual function void build_phase(uvm_phase phase);
    super.build_phase(phase);
    env = parser_env::type_id::create("env", this);
  endfunction

  virtual task run_sequences();
  endtask

  virtual task run_phase(uvm_phase phase);
    phase.raise_objection(this);
    run_sequences();
    // Give the last word time to be seen, then wait for its record.
    repeat (2) @(negedge env.agent.monitor.vif.clk);
    fork
      wait (env.agent.monitor.completed == env.agent.monitor.accepted);
      #100us `uvm_error("TEST", "timed out waiting for the last record")
    join_any
    disable fork;
    phase.drop_objection(this);
  endtask

  virtual function void final_phase(uvm_phase phase);
    uvm_report_server server = uvm_report_server::get_server();
    int errors = server.get_severity_count(UVM_ERROR) + server.get_severity_count(UVM_FATAL);
    if (errors == 0) $display("TEST PASSED: %s", get_type_name());
    else             $display("TEST FAILED: %s (%0d errors)", get_type_name(), errors);
  endfunction
endclass

// Random good and damaged frames plus every header length. Must reach every bin.
class parser_random_test extends parser_base_test;
  `uvm_component_utils(parser_random_test)
  function new(string name, uvm_component parent);
    super.new(name, parent);
  endfunction
  virtual function void build_phase(uvm_phase phase);
    uvm_config_db#(bit)::set(this, "env.coverage", "coverage_required", 1'b1);
    super.build_phase(phase);
  endfunction
  virtual task run_sequences();
    random_seq       randoms = random_seq::type_id::create("randoms");
    every_header_seq headers = every_header_seq::type_id::create("headers");
    randoms.start(env.agent.sequencer);
    headers.start(env.agent.sequencer);
  endtask
endclass

// 16 frame shapes, each cut off at every length from 0 bytes to complete.
class parser_length_test extends parser_base_test;
  `uvm_component_utils(parser_length_test)
  function new(string name, uvm_component parent);
    super.new(name, parent);
  endfunction
  virtual task run_sequences();
    every_length_seq seq = every_length_seq::type_id::create("seq");
    seq.start(env.agent.sequencer);
  endtask
endclass

// Frames without gaps while records are always taken: the input must never stall.
class parser_throughput_test extends parser_base_test;
  `uvm_component_utils(parser_throughput_test)
  function new(string name, uvm_component parent);
    super.new(name, parent);
  endfunction
  virtual task run_sequences();
    random_seq       randoms = random_seq::type_id::create("randoms");
    every_length_seq lengths = every_length_seq::type_id::create("lengths");
    randoms.count   = 1000;
    randoms.gap_pct = 0;
    randoms.start(env.agent.sequencer);
    lengths.start(env.agent.sequencer);
  endtask
  virtual function void check_phase(uvm_phase phase);
    if (env.agent.monitor.stalled_cycles != 0)
      `uvm_error("TEST", $sformatf("input stalled for %0d cycles", env.agent.monitor.stalled_cycles))
    if (env.agent.monitor.back_to_back < 1000)
      `uvm_error("TEST", "frames were not sent back to back")
  endfunction
endclass

// Records are taken only 3% of the time, so the parser has to stall its input.
class parser_backpressure_test extends parser_base_test;
  `uvm_component_utils(parser_backpressure_test)
  function new(string name, uvm_component parent);
    super.new(name, parent);
  endfunction
  virtual function void build_phase(uvm_phase phase);
    uvm_config_db#(int unsigned)::set(this, "env.agent.driver", "ready_pct", 3);
    super.build_phase(phase);
  endfunction
  virtual task run_sequences();
    random_seq seq = random_seq::type_id::create("seq");
    seq.count   = 1000;
    seq.gap_pct = 0;
    seq.start(env.agent.sequencer);
  endtask
  virtual function void check_phase(uvm_phase phase);
    if (env.agent.monitor.stalled_cycles == 0) `uvm_error("TEST", "the input never stalled")
  endfunction
endclass

// Resets in the middle of frames.
class parser_reset_test extends parser_base_test;
  `uvm_component_utils(parser_reset_test)
  function new(string name, uvm_component parent);
    super.new(name, parent);
  endfunction
  virtual task run_sequences();
    reset_seq seq = reset_seq::type_id::create("seq");
    seq.start(env.agent.sequencer);
  endtask
  virtual function void check_phase(uvm_phase phase);
    if (env.agent.monitor.resets < 60) `uvm_error("TEST", "too few resets happened")
  endfunction
endclass

// Jumbo frames and frames beyond the length counter.
class parser_long_test extends parser_base_test;
  `uvm_component_utils(parser_long_test)
  function new(string name, uvm_component parent);
    super.new(name, parent);
  endfunction
  virtual task run_sequences();
    long_seq seq = long_seq::type_id::create("seq");
    seq.start(env.agent.sequencer);
  endtask
endclass

// Compares each record with what Scapy says about the same frame.
class vector_checker extends uvm_subscriber #(frame_item);
  `uvm_component_utils(vector_checker)
  pkt_hdr_t    expected[$];
  int unsigned checked;

  function new(string name, uvm_component parent);
    super.new(name, parent);
  endfunction

  virtual function void write(frame_item t);
    pkt_hdr_t want;
    if (checked >= expected.size()) begin
      `uvm_error("VEC", "more records than frames")
      return;
    end
    want           = expected[checked];
    want.frame_len = 16'(t.data.size());
    want.dst_mac   = {t.data[0], t.data[1], t.data[2], t.data[3], t.data[4], t.data[5]};
    want.src_mac   = {t.data[6], t.data[7], t.data[8], t.data[9], t.data[10], t.data[11]};
    checked++;
    if (t.hdr !== want)
      `uvm_error("VEC", $sformatf("line %0d: %s\n  got   %p\n  scapy %p",
                                  checked, t.convert2string(), t.hdr, want))
  endfunction
endclass

class parser_vector_test extends parser_base_test;
  `uvm_component_utils(parser_vector_test)
  vector_checker checker_h;
  string         frames[$];

  function new(string name, uvm_component parent);
    super.new(name, parent);
  endfunction

  virtual function void build_phase(uvm_phase phase);
    super.build_phase(phase);
    checker_h = vector_checker::type_id::create("checker_h", this);
    read_vectors("tb/vectors.txt");
  endfunction

  virtual function void connect_phase(uvm_phase phase);
    env.agent.monitor.done_ap.connect(checker_h.analysis_export);
  endfunction

  // The order of the numbers is FIELDS in tools/make_vectors.py.
  function void read_vectors(string path);
    int          file, got;
    string       hex;
    int unsigned v[30];
    pkt_hdr_t    h;
    file = $fopen(path, "r");
    if (file == 0) `uvm_fatal("VEC", {"cannot open ", path})
    while ($fscanf(file, "%s", hex) == 1) begin
      foreach (v[i]) begin
        got = $fscanf(file, "%h", v[i]);
        if (got != 1) `uvm_fatal("VEC", "vectors.txt is damaged")
      end
      h                        = '0;
      h.has_vlan               = 1'(v[0]);
      h.has_ipv4               = 1'(v[1]);
      h.has_tcp                = 1'(v[2]);
      h.has_udp                = 1'(v[3]);
      h.errors.bad_ip_checksum = 1'(v[4]);
      h.vlan_tci               = 16'(v[5]);
      h.ethertype              = 16'(v[6]);
      h.ip_ihl                 = 4'(v[7]);
      h.ip_tos                 = 8'(v[8]);
      h.ip_total_len           = 16'(v[9]);
      h.ip_id                  = 16'(v[10]);
      h.ip_flags               = 3'(v[11]);
      h.ip_frag_offset         = 13'(v[12]);
      h.ip_ttl                 = 8'(v[13]);
      h.ip_protocol            = 8'(v[14]);
      h.ip_checksum            = 16'(v[15]);
      h.ip_src                 = v[16];
      h.ip_dst                 = v[17];
      h.src_port               = 16'(v[18]);
      h.dst_port               = 16'(v[19]);
      h.l4_checksum            = 16'(v[20]);
      h.udp_len                = 16'(v[21]);
      h.tcp_seq                = v[22];
      h.tcp_ack                = v[23];
      h.tcp_data_offset        = 4'(v[24]);
      h.tcp_flags              = 8'(v[25]);
      h.tcp_window             = 16'(v[26]);
      h.tcp_urgent             = 16'(v[27]);
      h.payload_offset         = 16'(v[28]);
      h.payload_len            = 16'(v[29]);
      frames.push_back(hex);
      checker_h.expected.push_back(h);
    end
    $fclose(file);
  endfunction

  virtual task run_sequences();
    vector_seq seq = vector_seq::type_id::create("seq");
    seq.frames = frames;
    seq.start(env.agent.sequencer);
  endtask

  virtual function void check_phase(uvm_phase phase);
    if (checker_h.checked != frames.size() || frames.size() == 0)
      `uvm_error("VEC", "not every frame was checked")
    `uvm_info("VEC", $sformatf("%0d frames compared with Scapy", checker_h.checked), UVM_LOW)
  endfunction
endclass
