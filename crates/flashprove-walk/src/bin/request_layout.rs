//! Real request layout and compressed coefficient diagnostic.
//! No algebraic verdict is produced.

use flashprove_field::{Ext3 as E, Fp};
use flashprove_iop::code::{ceil_log2, Codes};
use flashprove_iop::laid_tensor::{laid_tensor, IndexWeights};
use flashprove_iop::req_bound::BoundRequest;
use flashprove_iop::req_layout::ReqLayout;
use flashprove_transcript::first_query::parse_parameters;

fn e(x: u64) -> E {
    E::from_base(Fp::from_canonical(x).unwrap())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args()
        .nth(1)
        .ok_or("usage: request_layout PARAMETERS")?;

    let bytes = std::fs::read(path)?;
    let parameters = parse_parameters(&bytes)?;

    let item = |name: &str| {
        let mut found = parameters.items.iter().filter(|i| i.name == name);

        let first = found.next().ok_or("missing parameter item")?;

        if found.next().is_some() {
            return Err("duplicate parameter item");
        }

        Ok(first.value.as_slice())
    };

    let codes = Codes::parse(item("codes")?)?;

    let bound = BoundRequest::parse(item("request's shape")?)?;

    bound.validate_codes(&codes)?;

    let raw = item("layout")?;

    let layout = ReqLayout::parse(raw)?;

    if layout.to_bytes() != raw {
        return Err("layout round trip mismatch".into());
    }

    layout.validate(&bound.request, &codes)?;

    println!("REQ_LAYOUT_CANONICAL=PASS");
    println!("REQ_LAYOUT_VALIDATION=PASS");

    let mut total_arrays = 0_usize;
    let mut total_blocks = 0_usize;
    let mut coefficients = 0_usize;
    let mut entries = 0_u128;

    for (l, arrays) in layout.links.iter().enumerate() {
        println!("LAYOUT_LINK index={} arrays={}", l, arrays.len());

        for a in arrays {
            let shape = &bound.request.links[l].messages[a.message].shape;

            let code = &codes.base[shape.code.ok_or("missing code")? as usize];

            let m = &a.matrix;

            let wi = IndexWeights::powers(e(3), ceil_log2(m.size_i))?;

            let wc = IndexWeights::powers(e(5), ceil_log2(m.size_c))?;

            let scalar = e(7);

            total_arrays += 1;
            entries += u128::from(m.size_i) * u128::from(m.size_c);

            println!(
                "ARRAY link={} name={:?} message={} rows={} cols={} blocks={}",
                l,
                a.name,
                a.message,
                m.size_i,
                m.size_c,
                m.blocks.len()
            );

            for b in &m.blocks {
                total_blocks += 1;

                let t = laid_tensor(b, shape.main_rows, code.log_ell(), &wi, &wc, scalar)?;

                // Check the corners and an interior
                // point against the direct index oracle.
                let ni = 1_u64 << b.bits_i;
                let nc = 1_u64 << b.bits_c;

                for di in [0, ni / 2, ni - 1] {
                    for dc in [0, nc / 2, nc - 1] {
                        let i = b.first_i + di;
                        let c = b.first_c + dc;

                        let j = b.index(i, c, shape.main_rows, code.log_ell())?;

                        let expected = scalar * wi.at(i)? * wc.at(c)?;

                        if t.at(j) != expected {
                            return Err(format!(
                                "tensor mismatch: link {l}, array {}, index {j}",
                                a.name
                            )
                            .into());
                        }

                        coefficients += 1;
                    }
                }
            }
        }
    }

    if total_arrays == 0 || total_blocks == 0 {
        return Err("empty reference layout".into());
    }

    println!(
        "REQ_LAYOUT_OK links={} arrays={} blocks={} logical_entries={} coefficient_checks={}",
        layout.links.len(),
        total_arrays,
        total_blocks,
        entries,
        coefficients,
    );

    println!("REQ_LAYOUT_SCOPE=REAL_LAYOUT_STRUCTURAL_AND_COEFFICIENT_DIAGNOSTIC_NOT_A_VERDICT");

    Ok(())
}
