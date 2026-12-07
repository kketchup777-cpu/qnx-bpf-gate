// One-off behavioural check of a compiled policy against representative frames.
use sealed_gate_cli::bpf;
use sealed_gate_cli::spec;
use sealed_gate_cli::vm::CanFrame;

fn main() {
    let path = std::env::args().nth(1).unwrap();
    let text = std::fs::read_to_string(&path).unwrap();
    let parsed = spec::parse(&text).unwrap();
    let program = spec::compile(&parsed, sealed_gate_cli::crypto::sha256::sha256(text.as_bytes()));
    let blob = bpf::build(&program);
    let loaded = bpf::load(&blob).unwrap();
    let f = |id: u32, dlc: u8, data: [u8; 8]| CanFrame { can_id: id, dlc, flags: 0, seq: 1, data };
    let cases: Vec<(&str, CanFrame, u32)> = vec![
        ("steering in range (should PASS)", f(0x120, 8, { let mut d=[0u8;8]; d[0]=0x64; d }), 0),
        ("steering over torque (should BLOCK)", f(0x120, 8, { let mut d=[0u8;8]; d[0]=0xd1; d[1]=0x07; d }), 1),
        ("steering short dlc (should BLOCK)", f(0x120, 4, { let mut d=[0u8;8]; d[0]=0x64; d }), 1),
        ("throttle in range (should PASS)", f(0x130, 8, { let mut d=[0u8;8]; d[0]=200; d }), 0),
        ("throttle over range (should BLOCK)", f(0x130, 8, { let mut d=[0u8;8]; d[0]=251; d }), 1),
        ("unknown id (should BLOCK)", f(0x7ff, 8, [0u8;8]), 1),
    ];
    let mut ok = 0;
    for (name, frame, want) in &cases {
        let r = loaded.exec(frame);
        let good = r.verdict == *want && r.fault_code == 0;
        if good { ok += 1; }
        println!("{:<40} verdict={} want={} fault={} insn={} {}",
            name, r.verdict, want, r.fault_code, r.insn_used, if good {"ok"} else {"MISMATCH"});
    }
    println!("{}/{} behavioural checks passed", ok, cases.len());
    std::process::exit(if ok == cases.len() { 0 } else { 1 });
}
