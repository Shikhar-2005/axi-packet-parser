# AXI-Stream packet parser

A SystemVerilog block that reads Ethernet frames from a 32-bit AXI4-Stream and reports the
Ethernet, VLAN, IPv4, TCP and UDP header fields of each one. It is verified with a UVM
testbench and against packets built by [Scapy](https://scapy.net).

## The design

`rtl/axis_packet_parser.sv`

| Port | Meaning |
|---|---|
| `s_axis_*` | Incoming frames: `tdata[31:0]`, `tkeep`, `tvalid`, `tready`, `tlast` |
| `hdr_valid`, `hdr_ready` | Handshake for the result |
| `hdr` | One record per frame, defined in `rtl/packet_parser_pkg.sv` |

- **Timing:** `hdr_valid` rises one clock cycle after the edge that accepts the last word.
- **Throughput:** one word per cycle, with no gap needed between frames. The input stalls only
  while a finished frame waits for `hdr_ready`.
- **Header sizes:** every IPv4 header length (20 to 60 bytes) and TCP header length (20 to 60 bytes),
  with or without one VLAN tag.
- **Payload:** not copied. The record says where it starts (`payload_offset`) and how long it is
  (`payload_len`). Ethernet padding is not counted.

### Input format

- Byte 0 of the frame is `tdata[7:0]`.
- Every word is full except the last, whose valid bytes are the lowest ones.
- No preamble and no frame check sequence.

### Errors

| Flag | Raised when |
|---|---|
| `truncated` | The frame ends before the data its headers promise |
| `bad_ip_header` | Wrong version, header length below 20 bytes, or total length smaller than the header |
| `bad_ip_checksum` | The IPv4 header checksum does not add up |
| `bad_l4_header` | Impossible TCP header length or UDP length |

Fields of a header that is absent or unusable are zero, and `has_vlan`, `has_ipv4`, `has_tcp`
and `has_udp` say which ones are there.

### Not included

- TCP and UDP checksums are reported but not checked.
- IPv6, ARP and double VLAN tags are not decoded. The record still has the MAC addresses and EtherType.
- Only the first fragment of a split IP packet holds the TCP or UDP header, so only that one reports it.

## The testbench

| Test | What it checks |
|---|---|
| `parser_random_test` | 3,000 random frames, good and damaged, plus every header length combination. Fails unless every coverage bin is hit |
| `parser_length_test` | 16 frame shapes, each cut off at every length from 0 bytes up |
| `parser_vector_test` | 380 Scapy frames, compared with Scapy's own reading of them |
| `parser_throughput_test` | Frames sent without gaps: the input must never stall |
| `parser_backpressure_test` | Records are taken only 3% of the time |
| `parser_reset_test` | 60 resets in the middle of frames |
| `parser_long_test` | Jumbo frames, and frames longer than the 16-bit length counter |

The scoreboard parses each frame again byte by byte and compares the whole record. Assertions in
`tb/parser_if.sv` check that a waiting record never changes and that the input never stalls
without a reason.

## Running it

**Verilator** (5.054 or newer, with the `z3` solver installed):

```bash
git clone https://github.com/chipsalliance/uvm-verilator ../uvm-verilator
make                                     # all tests; the first build takes a few minutes
make run TEST=parser_random_test SEED=7  # one test
```

**Questa** (not tried yet):

```bash
make questa TEST=parser_random_test
```

The design passes synthesis for Xilinx 7-series in Yosys (about 3,100 LUTs and 1,600 flip-flops).
It has not been tried on a board, and no clock speed has been measured.

## Files

```
rtl/packet_parser_pkg.sv    the record and its error flags
rtl/axis_packet_parser.sv   the parser
tb/parser_if.sv             signals and assertions
tb/*.svh                    UVM classes
tb/vectors.txt              Scapy frames with their expected fields
tools/make_vectors.py       writes tb/vectors.txt
```
