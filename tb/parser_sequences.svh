class frame_seq_base extends uvm_sequence #(frame_item);
  `uvm_object_utils(frame_seq_base)

  function new(string name = "frame_seq_base");
    super.new(name);
  endfunction

  protected function frame_item make();
    frame_item f = frame_item::type_id::create("f");
    if (!f.randomize()) `uvm_fatal("RAND", "randomize failed")
    return f;
  endfunction

  protected task send(frame_item f);
    start_item(f);
    finish_item(f);
  endtask
endclass

// Random frames, good and damaged.
class random_seq extends frame_seq_base;
  `uvm_object_utils(random_seq)
  int unsigned count   = 3000;
  int unsigned gap_pct = 20;

  function new(string name = "random_seq");
    super.new(name);
  endfunction

  virtual task body();
    frame_item f;
    repeat (count) begin
      f = make();
      f.build();
      f.gap_pct = gap_pct;
      send(f);
    end
  endtask
endclass

// The same frames cut off at every possible length, including zero bytes.
class every_length_seq extends frame_seq_base;
  `uvm_object_utils(every_length_seq)

  function new(string name = "every_length_seq");
    super.new(name);
  endfunction

  virtual task body();
    frame_item whole, part;
    for (int shape = 0; shape < 16; shape++) begin
      whole          = make();
      whole.kind     = shape[0] ? frame_item::TCP : frame_item::UDP;
      whole.vlan     = shape[1];
      whole.ihl      = shape[2] ? 4'd15 : 4'd5;
      whole.doff     = shape[3] ? 4'd15 : 4'd5;
      whole.fault    = frame_item::NONE;
      whole.fragment = 1'b0;
      whole.payload  = 9;
      whole.pad      = 1'b0;
      whole.build();
      for (int n = 0; n <= whole.data.size(); n++) begin
        part = frame_item::type_id::create("part");
        for (int i = 0; i < n; i++) part.data.push_back(whole.data[i]);
        send(part);
      end
    end
  endtask
endclass

// Every header length combination, valid frames only.
class every_header_seq extends frame_seq_base;
  `uvm_object_utils(every_header_seq)

  function new(string name = "every_header_seq");
    super.new(name);
  endfunction

  virtual task body();
    frame_item f;
    for (int tag = 0; tag < 2; tag++)
      for (int i = 5; i < 16; i++)
        for (int d = 4; d < 16; d++) begin  // d = 4 stands for UDP
          f          = make();
          f.kind     = (d == 4) ? frame_item::UDP : frame_item::TCP;
          f.vlan     = 1'(tag);
          f.ihl      = 4'(i);
          f.doff     = 4'(d);
          f.fault    = frame_item::NONE;
          f.fragment = 1'b0;
          f.build();
          send(f);
        end
  endtask
endclass

// Frames written by Scapy (see tools/make_vectors.py).
class vector_seq extends frame_seq_base;
  `uvm_object_utils(vector_seq)
  string frames[$];

  function new(string name = "vector_seq");
    super.new(name);
  endfunction

  virtual task body();
    frame_item f;
    string     hex;
    foreach (frames[n]) begin
      f   = frame_item::type_id::create("f");
      hex = frames[n];
      for (int i = 0; i < hex.len(); i += 2) f.data.push_back(8'(hex.substr(i, i + 1).atohex()));
      send(f);
    end
  endtask
endclass

// Resets in the middle of frames, each followed by good frames.
class reset_seq extends frame_seq_base;
  `uvm_object_utils(reset_seq)

  function new(string name = "reset_seq");
    super.new(name);
  endfunction

  virtual task body();
    frame_item f;
    for (int n = 1; n <= 60; n++) begin
      f       = make();
      f.fault = frame_item::NONE;
      f.pad   = 1'b1;
      f.build();
      f.reset_after = 1 + (n % ((f.data.size() + 3) / 4));
      send(f);
      repeat (2) begin
        f = make();
        f.build();
        send(f);
      end
    end
  endtask
endclass

// Jumbo frames, and one long enough to pin the length counter at its limit.
class long_seq extends frame_seq_base;
  `uvm_object_utils(long_seq)

  function new(string name = "long_seq");
    super.new(name);
  endfunction

  virtual task body();
    int unsigned sizes[7] = '{1499, 1500, 8900, 8999, 65400, 65535, 70000};
    frame_item   f;
    foreach (sizes[n]) begin
      f          = make();
      f.kind     = (n % 2 == 0) ? frame_item::UDP : frame_item::TCP;
      f.fault    = frame_item::NONE;
      f.fragment = 1'b0;
      f.ihl      = 4'd5;
      f.doff     = 4'd5;
      f.payload  = 1000;
      f.build();
      while (f.data.size() < sizes[n]) f.data.push_back(8'($urandom));
      send(f);
    end
    f = make();
    f.build();
    send(f);
  endtask
endclass
