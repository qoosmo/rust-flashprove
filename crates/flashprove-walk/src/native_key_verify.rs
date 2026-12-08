
// Autonomous native KEY verification.
// Intermediate library boundary; not yet a
// production acceptance API.

#![allow(unused_variables)]
#![allow(unused_mut)]

use super::*;

const ONCE:u64=0x46524d02;
const SHARED:u64=0x4c494e01;
const SECOND:u64=0x4c494e02;

fn hex(x:&[u8])->String {
    x.iter().map(|v|format!("{v:02x}")).collect()
}

#[derive(Debug,Clone,PartialEq,Eq)]
pub enum KeyVerificationError {
    InputLimit,
    InvalidInput(String),
    Rejected(String),
    InternalPanic,
}

// Preliminary supported-profile limits.
// These are not a complete resource policy.

const MAX_PROOF:usize=64*1024*1024;
const MAX_POLICY:usize=1024*1024;
const MAX_LAYOUT:usize=16*1024*1024;
const MAX_SCALES:usize=1024*1024;


/// An anchor authenticated by the native KEY verifier.
///
/// No public constructor. Identity alone is insufficient.
/// Construction requires successful KEY verification.
#[derive(Debug)]
pub struct TestedTable {
    anchor: crate::native_model_identity::IdentifiedAnchor,
    configuration: [u8;32],
}

impl TestedTable {
    pub fn identity(&self)->[u8;32] {
        self.anchor.id()
    }

    pub fn root(&self)->[u8;32] {
        self.anchor.table().root()
    }

    pub fn configuration(&self)->[u8;32] {
        self.configuration
    }

    pub fn name(&self)->Vec<u8> {
        self.anchor.table().name()
    }

    pub fn table_item(&self)->Vec<u8> {
        self.anchor.table().table_item()
    }

    pub fn record(&self)->&[u8] {
        self.anchor.table().record()
    }
}

pub fn verify_key(
    proof:&[u8],
    policy:&[u8],
    layout:&[u8],
    scales:&[u8],
    expected_identity:[u8;32],
)->Result<TestedTable,KeyVerificationError> {

    if proof.is_empty()
        ||proof.len()>MAX_PROOF
        ||policy.len()>MAX_POLICY
        ||layout.len()>MAX_LAYOUT
        ||scales.len()>MAX_SCALES
    {
        return Err(
            KeyVerificationError::InputLimit
        );
    }

    let result=std::panic::catch_unwind(|| {
        // Reject an invalid envelope or identity
        // before expensive parameter construction.

        let config=crate::native_model_identity
            ::configuration(policy,layout,scales)
            .map_err(KeyVerificationError::InvalidInput)?;

        let shape=crate::native_model_identity
            ::public_shape(policy)
            .map_err(KeyVerificationError::InvalidInput)?;

        let table=crate::native_model_identity
            ::read_unproved_table(
                proof,
                crate::native_model_identity
                    ::TableRole::Anchor,
                config,
                shape,
            )
            .map_err(KeyVerificationError::InvalidInput)?;

        let identified=crate::native_model_identity
            ::identify_anchor(
                table,
                &expected_identity,
            )
            .map_err(KeyVerificationError::Rejected)?;

        let p=crate::native_key_inputs::derive(
            policy,layout,scales
        ).map_err(KeyVerificationError::InvalidInput)?;

        let schedule=crate::native_key_schedule
            ::derive(policy,&p)
            .map_err(KeyVerificationError::InvalidInput)?;

        verify_key_in_memory(
            proof.to_vec(),
            policy.to_vec(),
            layout.to_vec(),
            scales.to_vec(),
            p.once,
            p.shared,
            p.second,
            schedule,
            expected_identity,
        ).map_err(KeyVerificationError::Rejected)?;

        // The complete native cryptographic engine
        // has succeeded, including EOF and lifecycle.
        // Only this path constructs TestedTable.

        Ok(TestedTable {
            anchor: identified,
            configuration: config,
        })
    });

    match result {
        Ok(value)=>value,
        Err(_)=>Err(
            KeyVerificationError::InternalPanic
        ),
    }
}

    pub(crate) fn verify_key_in_memory(
        proof: Vec<u8>,
        policy: Vec<u8>,
        layout: Vec<u8>,
        scales: Vec<u8>,
        p1_bytes: Vec<u8>,
        p2_bytes: Vec<u8>,
        p3_bytes: Vec<u8>,
        schedule: OpeningSchedule,
        expected_identity: [u8;32],
    ) -> Result<(),String> {

        verify_key_in_memory_impl(proof,policy,layout,scales,p1_bytes,p2_bytes,p3_bytes,schedule,expected_identity, false, false, false)
    }

    fn verify_key_in_memory_impl(
        proof: Vec<u8>,
        policy: Vec<u8>,
        layout: Vec<u8>,
        scales: Vec<u8>,
        p1_bytes: Vec<u8>,
        p2_bytes: Vec<u8>,
        p3_bytes: Vec<u8>,
        schedule: OpeningSchedule,
        expected_identity: [u8;32],
        wf_only: bool,
        wf_tamper: bool,
        lin_tamper: bool,
    ) -> Result<(),String> {

        // Partial execution is never available to the production authentication API.
        if (wf_only || wf_tamper || lin_tamper) && !cfg!(test) {return Err("partial KEY execution is test-only".into());}
        if wf_tamper && !wf_only {return Err("WF fault injection requires isolated test".into());}
        if lin_tamper && (wf_only || wf_tamper) {return Err("LIN fault injection requires full algebraic execution".into());}
        let configuration=configuration_digest(
            &[&policy,&layout,&scales]
        ).unwrap();

        let shape=crate::native_model_identity
            ::public_shape(&policy).unwrap();

        let table=crate::native_model_identity
            ::read_unproved_table(
                &proof,
                crate::native_model_identity
                    ::TableRole::Anchor,
                configuration,
                shape,
            ).unwrap();

        assert!(table.proof_offset() < proof.len());


        let actual_identity=
            crate::native_model_identity
                ::candidate_id(&table)?;

        if actual_identity != expected_identity {
            return Err(
                "KEY: published model identity mismatch"
                    .into()
            );
        }

        let root=table.root();
        let table_item=table.table_item();

        let record_seed=crate::native_model_identity
            ::record_seed_bytes(&table).unwrap();

        let record_draws=shape.answers as u64*(u64::from(shape.code.log_ell())+1);
        assert_eq!(record_seed.len() as u64,24*record_draws);



        let mut p1=parse_parameters(&p1_bytes).unwrap();

        let p2=parse_parameters(&p2_bytes).unwrap();
        let p3=parse_parameters(&p3_bytes).unwrap();

        assert!(!p1.rounds.is_empty() && !p2.rounds.is_empty() && !p3.rounds.is_empty());
        let wf_stages=crate::native_key_schedule::wf_stages(&policy,&p1)?;
        let wf_first=wf_stages[0];
        let wf_stage_count=wf_stages.len();
        let wf_codes=flashprove_iop::code::Codes::parse(item(&p1.items,"codes").unwrap()).unwrap();
        let wf_lin=flashprove_iop::shapes::LinShape::parse(item(&p1.items,"the test on the table").unwrap()).unwrap();

        // Digest the ORIGINAL complete parameters.
        let pd1=parameters_digest(&p1_bytes).unwrap();
        let pd2=parameters_digest(&p2_bytes).unwrap();
        let pd3=parameters_digest(&p3_bytes).unwrap();

        assert_eq!(p1.rounds[0].name,"RECORD");
        assert_eq!(p1.rounds[0].count,1);
        assert_eq!(p1.rounds[0].draw_e as u64,record_draws);
        assert_eq!(p1.rounds[0].nonzero,1);

        // RECORD is not an executable chain round.
        p1.rounds.remove(0);

        for p in [&p1,&p2,&p3] {
            assert_eq!(
                item(&p.items,"configuration").unwrap(),
                configuration.as_slice()
            );
        }

        for n in ["codes","the test on the table"] {
            assert_eq!(
                item(&p1.items,n).unwrap(),
                item(&p2.items,n).unwrap()
            );
        }

        let binding=BindingShape::from_item(
            item(&p1.items,"binding tree").unwrap()
        ).unwrap();

        assert_eq!(binding.log_leaves,0);
        assert_eq!(binding.salt_bytes,40);



        assert!(!schedule.by_round.is_empty());

        let mut session=Session::default();

        let statement1=crate::native_statement
            ::encode_items(&[
                ("table",&table_item),
            ]).unwrap();


        let mut key_lin_live: Option<(
            crate::model_weight_pending::LinFirstLive,
            flashprove_iop::psc_session::PscSession,
            flashprove_iop::book::TreeBook,
        )> = None;

        let c1=walk_chain(
            &proof,
            table.proof_offset(),
            &ChainInputs {
                label:ONCE,
                plan:&p1,
                parameters_digest:pd1,
                statement:&statement1,
                configuration,
                schedule:&schedule,
                given_salt:None,
                table_root:Some(root),
                follows:&[],
            },
            &mut session,
        ).map_err(|e|format!("KEY one-time replay: {e:?}"))?;

        assert_eq!(c1.rounds.len() as u64,p1.rounds.iter().map(|r|r.count as u64).sum::<u64>());
        assert_eq!(c1.roots.len() as u64,p1.rounds.iter().map(|r|r.roots as u64*r.count as u64).sum::<u64>());
        assert_eq!(c1.openings.len(),wf_stage_count);





        // Locate the two unshifted WF lookups from
        // the executed transcript, not fixed offsets.

        let lookup_rounds:Vec<_>=c1.rounds.iter()
            .filter(|r|r.name=="LKP")
            .map(|r|r.round)
            .collect();

        assert_eq!(lookup_rounds.len(),2);

        for (i,rno) in lookup_rounds.iter().enumerate() {
            let mut draw=c1.draw(*rno).unwrap();

            let alpha=draw.extension().unwrap();


        }



        let model=crate::native_wf_model
            ::derive(&policy).unwrap();

        assert_eq!(model.lookups.len(),2);
        // Both pinned model geometries use the same unsplit LIN contract.
        if !wf_only && !matches!((model.k_col,model.pending,model.rows),(11,8,59392)|(18,24,3076096)) {
            return Err("KEY: unsupported BATT/LIN model geometry".into());
        }
        let samples=shape.answers;
        assert_eq!(samples,1);
        let wf_main_row_bits=flashprove_iop::code::ceil_log2(model.main_rows);
        let wf_mask_row_bits=flashprove_iop::code::ceil_log2(model.own_mask_rows);
        let wf_main_ell=wf_codes.base[wf_first.code as usize].ell;
        let wf_mask_ell=wf_codes.mask[wf_first.mask_code as usize].ell;
        let wf_notice_shape=flashprove_iop::shapes::OracleShape {
            code:Some(wf_first.code),main_rows:model.main_rows,main_deg:1,
            mask_rows:model.own_mask_rows,mask_code:Some(wf_first.mask_code),answers:samples,
        };
        let wf_cube=flashprove_iop::send::cube(&wf_codes,&wf_notice_shape);
        let ordinary_rows=usize::try_from(model.batched_rows-u64::from(samples)).map_err(|_|"WF row count")?;
        let bat_round=c1.rounds.iter().find(|r|r.name=="BAT").ok_or("WF BAT missing")?.round;
        let mut wf_addresses=Vec::<u64>::new();
        let mut index_addresses=Vec::<u64>::new();





        let mut derived=Vec::new();

        for (i,l) in model.lookups.iter().enumerate() {
            let mut draw=c1.draw(lookup_rounds[i]).unwrap();

            let alpha=draw.extension().unwrap();

            let mut padding=0_u64;
            let mut capacity=0_u64;
            let mut occupied=0_u64;

            for (j,part) in l.parts.iter().enumerate() {
                let cap=1_u64
                    .checked_shl(part.log_places)
                    .unwrap();

                let mut upto=0_u64;
                let mut real=0_u64;
                let mut gaps=0_u64;

                for r in &part.runs {
                    assert!(r.first_place>=upto);

                    gaps=gaps.checked_add(
                        r.first_place-upto
                    ).unwrap();

                    real=real.checked_add(
                        r.places
                    ).unwrap();

                    upto=r.first_place
                        .checked_add(r.places)
                        .unwrap();

                    assert!(upto<=cap);
                }

                gaps=gaps.checked_add(cap-upto).unwrap();

                assert_eq!(real+gaps,cap);

                let cols=1_u64
                    .checked_shl(model.k_col)
                    .unwrap();

                capacity=capacity.checked_add(
                    cap.checked_mul(cols).unwrap()
                ).unwrap();

                occupied=occupied.checked_add(
                    real.checked_mul(cols).unwrap()
                ).unwrap();

                padding=padding.checked_add(
                    gaps.checked_mul(cols).unwrap()
                ).unwrap();


            }

            assert_eq!(occupied+padding,capacity);

            // Exact upstream lkp_shape()/wf_lookups():
            // the table is the integer range,
            // its padding key is 0, and theta=0.
            // Hence a = alpha^padding.

            let mut a=flashprove_field::Ext3::ONE;
            let mut base=alpha;
            let mut n=padding;

            while n!=0 {
                if n&1!=0 {
                    a=a*base;
                }

                base=base*base;
                n>>=1;
            }



            let ab=alpha.to_le_bytes();
            let fb=a.to_le_bytes();

            let at=i*8*24;





            derived.extend_from_slice(&ab);
            derived.extend_from_slice(&fb);




        }







        let mut table_values=Vec::new();
        let mut key_values=Vec::new();

        let mut leaf_values=Vec::new();

        let mut bat_targets=
            Vec::<flashprove_field::Ext3>::new();

        let mut bat_row_names=String::new();

        let mut wf_main=vec![
            flashprove_field::Ext3::ZERO;
            1_usize<<wf_cube.main_bits
        ];

        let mut wf_mask=vec![
            flashprove_field::Ext3::ZERO;
            1_usize<<wf_cube.mask_bits
        ];

        let mut pending_keys=String::new();

        let mut batt_targets=Vec::new();

        let mut batt_row_weights:Vec<Vec<(usize,flashprove_field::Ext3)>>=
            Vec::new();



        let mut wf_index_ids=Vec::new();

        let mut batt_inherited_addresses =
            Vec::<(u32,u64)>::new();

        let mut batt_inherited_masks:Vec<Vec<flashprove_field::Ext3>>=
            Vec::new();

        let mut batt_points=Vec::new();

        let mut batt_key_data=Vec::new();


        let mut coefficient_rows=0_usize;

        let gamma=c1.draw(bat_round).unwrap()
            .extension().unwrap();

        let mut bat_powers=vec![
            flashprove_field::Ext3::ONE;
            ordinary_rows+1
        ];

        for j in 1..bat_powers.len() {
            bat_powers[j]=bat_powers[j-1]*gamma;
        }



        let mut physical_wf=0_u64;
        let mut physical_index=0_u64;

        let mut mask_map=String::new();
        let mut equation_map=String::new();

        let mut endpoint_count=0_usize;
        let mut mapped_terms=0_usize;
        let mut mapped_equations=0_usize;

        let mut final_slots=0_usize;
        let mut final_equations=0_usize;
        let mut pending_leaves=0_usize;

        let mut total_levels=0_usize;
        let mut total_equations=0_usize;
        let mut total_slots=0_usize;


        for (i,l) in model.lookups.iter().enumerate() {
            use flashprove_field::Ext3 as E;

            use flashprove_iop::hidden::Affine;

            use crate::lookup_levels::{
                LookupState,
                draw_point,
                eq_index,
            };

            let live=l.planes.count as usize;
            let mu=l.planes.mu as usize;

            assert!((1..=6).contains(&mu));

            let at=lookup_rounds[i] as usize;

            // The executed round number is one-based.
            // Its numeric value is the zero-based
            // cursor of the following PSC epsilon.

            let mut padding=0_u64;

            for part in &l.parts {
                let cap=1_u64<<part.log_places;

                let used:u64=part.runs.iter()
                    .map(|r|r.places)
                    .sum();

                padding+=(cap-used)<<model.k_col;
            }

            let mut draw=c1.draw(lookup_rounds[i]).unwrap();

            let alpha=draw.extension().unwrap();

            let mut a=E::ONE;
            let mut x=alpha;
            let mut n=padding;

            while n>0 {
                if n&1!=0 {
                    a=a*x;
                }

                x=x*x;
                n>>=1;
            }

            let capacity=usize::try_from(
                model.own_masks+model.index_masks
            ).unwrap();

            let ties=crate::lookup_tie
                ::reconstruct_root_ties(
                    &proof,
                    &c1,
                    at,
                    capacity,
                    live,
                    a,
                ).unwrap();

            assert_eq!(ties.plane_roots.len(),live);
            assert_eq!(ties.equations.len(),live-1);

            assert_eq!(
                ties.next_slot as usize,
                6*(live-1)+1
            );

            let mut state=LookupState {
                slots:ties.slots,
                equations:ties.equations,
                next_slot:ties.next_slot,
                at:ties.next_index,
                key_root:ties.key_root,
                plane_roots:ties.plane_roots,
            };



            let key_roots=crate::lookup_tie
                ::wf_split_products(
                    &proof,
                    &c1,
                    &mut state,
                    l.parts.len(),
                ).unwrap();

            assert_eq!(key_roots.len(),l.parts.len());

            assert_eq!(
                state.equations.len(),
                live-1+l.parts.len()-1
            );

            assert_eq!(
                state.next_slot as usize,
                6*(live-1)+1+5*(l.parts.len()-1)
            );



            let mut point=draw_point(
                &c1,
                state.at,
                "JOIN",
                mu
            ).unwrap();

            state.at+=1;

            // Native eq_index() takes coordinates
            // in high-bit-first order.
            point.reverse();

            let mut table=Affine::default();

            for (j,&root) in state.plane_roots.iter()
                .enumerate()
            {
                table.add_scaled(
                    &Affine::slot(root),
                    eq_index(&point,j)
                );
            }

            // Unused planes correspond to public
            // zero multiplicities and product root 1.
            let mut inactive=E::ZERO;

            for j in live..(1_usize<<mu) {
                inactive+=eq_index(&point,j);
            }

            table.add_scaled(
                &Affine::constant(inactive),
                E::ONE
            );

            let value=state.slots.public_part(
                &table
            ).unwrap();

            let actual=value.to_le_bytes();

            let note_index=8*i+2;



            table_values.extend_from_slice(&actual);








            use crate::lookup_levels::{
                ProductClaim,
                level,
                default_order,
            };

            let initial_at=state.at;
            let initial_slots=state.next_slot as usize;
            let initial_equations=state.equations.len();

            let mut key_ends=Vec::new();

            let mut index_slots=
                std::collections::BTreeSet::<u32>::new();


            let mut levels=0_usize;
            let mut expected_slots=0_usize;
            let mut expected_rounds=0_usize;

            // Steps 3 and 4 of upstream lkp_run():
            // key product trees first, then table.

            for (part,root_claim) in
                l.parts.iter().zip(key_roots.into_iter())
            {
                let depth=(
                    part.log_places+model.k_col
                ) as usize;

                let mut claim=ProductClaim {
                    rho:Vec::new(),
                    claim:root_claim,
                };

                for k in 0..depth {
                    let order=if k+1==depth {
                        let mut order:Vec<usize>=
                            l.first_bound.iter()
                                .map(|&x|x as usize)
                                .collect();

                        assert!(
                            order.iter().all(|&x|x<k)
                        );

                        for x in (0..k).rev() {
                            if !order.contains(&x) {
                                order.push(x);
                            }
                        }

                        assert_eq!(order.len(),k);
                        order
                    } else {
                        default_order(k)
                    };

                    claim=level(
                        &proof,
                        &c1,
                        &mut state,
                        &claim,
                        &order,
                    ).unwrap();

                    assert_eq!(claim.rho.len(),k+1);

                    // The final key product level
                    // draws its last two masks from
                    // the separate index-mask ledger.

                    if k+1==depth {
                        let first=state.next_slot-2;

                        assert!(index_slots.insert(first));

                        assert!(
                            index_slots.insert(first+1)
                        );

                        endpoint_count+=2;


                    }


                    levels+=1;
                    expected_slots+=2*k+5;
                    expected_rounds+=k+4;
                }



                key_ends.push(claim);
            }

            assert_eq!(key_ends.len(),l.parts.len());

            let mut table_claim=ProductClaim {
                rho:point,
                claim:table,
            };

            for k in 0..l.d as usize {
                let variables=mu+k;

                let order=default_order(variables);

                table_claim=level(
                    &proof,
                    &c1,
                    &mut state,
                    &table_claim,
                    &order,
                ).unwrap();

                assert_eq!(
                    table_claim.rho.len(),
                    variables+1
                );

                levels+=1;
                expected_slots+=2*variables+5;
                expected_rounds+=variables+4;
            }

            assert_eq!(
                table_claim.rho.len(),
                mu+l.d as usize
            );

            assert_eq!(
                state.at,
                initial_at+expected_rounds
            );

            assert_eq!(
                state.next_slot as usize,
                initial_slots+expected_slots
            );

            assert_eq!(
                state.equations.len(),
                initial_equations+levels
            );

            state.slots.require_initialized(
                state.next_slot as usize
            ).unwrap();



            assert_eq!(
                c1.rounds[state.at].name,
                "PSC epsilon"
            );

            // Upstream LKP terminal key claim:
            // alpha - leaf value.
            //
            // The public padding contribution
            // vanishes here because its table
            // value is zero and theta is zero.
            //
            // This does NOT remove padding from
            // the pending matrix coefficient vector.

            for (j,key) in key_ends.iter().enumerate() {
                let leaf=state.slots.public_part(
                    &key.claim
                ).unwrap();

                let target=alpha-leaf;

                let actual=target.to_le_bytes();

                let note=8*i+4+j;



                key_values.extend_from_slice(&actual);




            }

            total_levels+=levels;
            total_equations+=state.equations.len();
            total_slots+=state.next_slot as usize;





            let before_at=state.at;
            let before_slots=state.next_slot as usize;
            let before_equations=state.equations.len();

            let d=l.d as usize;
            let m=d+mu;

            let leaves=crate::lookup_leaves::run_generic(
                &proof,
                &c1,
                &mut state,
                &table_claim,
                d,
            ).unwrap();

            assert_eq!(
                leaves.pending_leaf.point.len(),
                m
            );

            assert_eq!(leaves.bit_point.len(),m);

            // The generic leaves reduction uses
            // the default high-bit-first order.
            //
            // The high d variables select the
            // public table row. The low mu
            // variables select its plane.

            let z=&leaves.pending_leaf.point;

            let mut table_at=E::ZERO;
            let mut two_to=E::ONE;

            for j in 0..d {
                table_at+=two_to*z[d-1-j];
                two_to+=two_to;
            }

            let factor=alpha-E::ONE-table_at;

            let actual=factor.to_le_bytes();

            let note=8*i+3;



            leaf_values.extend_from_slice(&actual);

            let expected_leaf_slots=1+2*d+mu;
            let expected_bit_slots=2*m+4;

            let expected_slots=
                expected_leaf_slots+expected_bit_slots;

            assert_eq!(
                state.next_slot as usize,
                before_slots+expected_slots
            );

            assert_eq!(
                state.at,
                before_at+2*m+5
            );

            assert_eq!(
                state.equations.len(),
                before_equations+1
            );

            assert_eq!(
                leaves.bit_slot+1,
                state.next_slot
            );

            state.slots.require_initialized(
                state.next_slot as usize
            ).unwrap();

            let expected_next=if i+1<lookup_rounds.len() {
                lookup_rounds[i+1] as usize
            } else {
                bat_round as usize
            };

            assert_eq!(state.at+1,expected_next);

            let next_name=&c1.rounds[state.at].name;

            assert_eq!(
                next_name,
                if i==0 {"LKP"} else {"BAT"}
            );













            assert_eq!(
                index_slots.len(),
                2*l.parts.len()
            );

            // Map local virtual slots to actual
            // oracle addresses, maintaining both
            // physical ledgers across the lookups.

            let mut address_map=Vec::new();

            for slot in 0..state.next_slot {
                let (oracle,address)=
                    if index_slots.contains(&slot) {
                        let address=physical_index;

                        physical_index+=1;
                        index_addresses.push(address);
                        (0_u32,address)
                    } else {
                        let stride=1_u64<<wf_mask_row_bits;
                        let row=physical_wf % stride;
                        if row>=model.own_mask_rows {physical_wf+=stride-row;}
                        let address=physical_wf;
                        physical_wf+=1;
                        wf_addresses.push(address);
                        (1_u32,address)
                    };

                address_map.push((oracle,address));

                mask_map.push_str(&format!(
                    "{}\t{}\t{}\t{}\n",
                    l.name,slot,oracle,address
                ));
            }

            assert_eq!(
                address_map.len(),
                state.next_slot as usize
            );

            // Materialize every reconstructed
            // affine equation. Keep the public
            // constant and all mask coefficients.
            //
            // This exports obligations, not
            // authenticated equation verdicts.

            for (row,eq) in
                state.equations.iter().enumerate()
            {
                let materialized=state.slots
                    .materialize(eq).unwrap();

                let constant=materialized.constant
                    .to_le_bytes();

                let ch:String=constant.iter()
                    .map(|x|format!("{x:02x}"))
                    .collect();

                equation_map.push_str(&format!(
                    "ROW\t{}\t{}\t{}\n",
                    l.name,row,ch
                ));

                for (&slot,&coefficient) in
                    &materialized.coefficients
                {
                    let (oracle,address)=
                        address_map[slot as usize];

                    let bytes=coefficient.to_le_bytes();

                    let h:String=bytes.iter()
                        .map(|x|format!("{x:02x}"))
                        .collect();

                    equation_map.push_str(&format!(
                        "TERM\t{}\t{}\t{}\t{}\t{}\n",
                        l.name,row,oracle,address,h
                    ));

                    mapped_terms+=1;
                }

                mapped_equations+=1;
            }





            // Statement::begin_run() places ordinary
            // claims first and SEND sample claims last.
            //
            // The generic equation representation is:
            //
            // constant + linear form = 0.
            //
            // Therefore the Row target is -constant.

            let first_row=bat_targets.len();

            // Native WF multiplicity layout:
            // aligned blocks of live planes,
            // ordered by decreasing block size,
            // with stable order on ties.

            let placed:Vec<_>=model.blocks.iter().map(|b| (
                b.lookup,b.first_plane as usize,b.plane_bits as usize,b.row as usize,b.first_place as usize
            )).collect();
            for &(lookup,first,b,row,off) in &placed {
                let width=1_usize<<(b+model.lookups[lookup].d as usize);
                assert!(row<model.main_rows as usize && off%width==0 && off+width<=wf_main_ell as usize);
                assert!(first+(1_usize<<b)<=model.lookups[lookup].planes.count as usize);
            }

            // Add one materialized masked
            // equation to the batched vector.

            let add_masks=|
                eq:&Affine,
                scale:E,
                wf_mask:&mut Vec<E>
            | {
                let v=state.slots
                    .materialize(eq).unwrap();

                for (&slot,&coeff) in
                    &v.coefficients
                {
                    let (oracle,address)=
                        address_map[slot as usize];

                    assert_eq!(
                        oracle,1,
                        "WF row unexpectedly reads index masks"
                    );

                    wf_mask[address as usize]
                        +=scale*coeff;
                }
            };

            // Expand only the compact public
            // multiplicity layout, not the
            // original millions of weight keys.

            let add_main=|
                point:&[E],
                scale:E,
                wf_main:&mut Vec<E>
            | {
                for &(lookup,first,b,physical_row,off)
                    in &placed
                {
                    if lookup!=i {
                        continue;
                    }

                    for row in 0..(1_usize<<d) {
                        for j in 0..(1_usize<<b) {
                            let plane=first+j;

                            let full=
                                (row<<mu)|plane;

                            let weight=
                                eq_index(point,full);

                            let address=
                                physical_row+((off+j+(row<<b))<<wf_main_row_bits);

                            wf_main[address]
                                +=scale*weight;
                        }
                    }
                }
            };

            // All ordinary affine equations,
            // with the leaves row inserted before
            // the terminal Booleanity equation.

            for (j,eq) in
                state.equations.iter().enumerate()
            {
                let row=first_row+j;

                if j+1==state.equations.len() {
                    let scale=bat_powers[row];

                    add_masks(
                        &leaves.pending_leaf.mask_part,
                        scale,
                        &mut wf_mask
                    );

                    add_main(
                        &leaves.pending_leaf.point,
                        scale
                            *leaves.pending_leaf.array_scale
                            *factor,
                        &mut wf_main
                    );

                    coefficient_rows+=1;

                    add_masks(
                        eq,
                        bat_powers[row+1],
                        &mut wf_mask
                    );
                } else {
                    add_masks(
                        eq,
                        bat_powers[row],
                        &mut wf_mask
                    );
                }

                coefficient_rows+=1;
            }

            // Bind the masked Booleanity endpoint
            // to the committed multiplicity map.

            let bit_scale=bat_powers[first_row+state.equations.len()+1];

            add_main(
                &leaves.bit_point,
                bit_scale,
                &mut wf_main
            );

            add_masks(
                &Affine::slot(leaves.bit_slot),
                E::ZERO-bit_scale,
                &mut wf_mask
            );

            coefficient_rows+=1;

            // Multiplicity count:
            // sum of 2^plane * b(row,plane).

            let mut plane_weights=Vec::new();
            let mut two=E::ONE+E::ONE;
            let mut w=E::ONE;

            for _ in 0..(1_usize<<mu) {
                plane_weights.push(w);
                w*=two;
            }

            let count_scale=
                bat_powers[first_row+state.equations.len()+2];

            for &(lookup,first,b,physical_row,off) in &placed {
                if lookup!=i {
                    continue;
                }

                for row in 0..(1_usize<<d) {
                    for j in 0..(1_usize<<b) {
                        let address=
                            physical_row+((off+j+(row<<b))<<wf_main_row_bits);

                        wf_main[address]+=
                            count_scale
                            *plane_weights[first+j];
                    }
                }
            }

            coefficient_rows+=1;

            // Preserve the pending key endpoints
            // for the subsequent BATT stage.
            // No expansion of matrix entries here.

            for (j,key) in key_ends.iter().enumerate() {


                let v=state.slots
                    .materialize(&key.claim)
                    .unwrap();


                // WF pending-row transformation.
                //
                // Lookup keys include a public offset.
                // Remove its contribution before BATT.

                let lookup=l;
                let part=&lookup.parts[j];

                let k_col=model.k_col as usize;
                let place_bits=part.log_places as usize;

                assert_eq!(
                    key.rho.len(),
                    k_col+place_bits
                );

                // Native point is high-bit-first.
                // The place variables are its prefix.

                let place_point=&key.rho[..place_bits];

                let mut place_eq=
                    vec![E::ONE];

                for &z in place_point {
                    let mut next=Vec::with_capacity(
                        2*place_eq.len()
                    );

                    for &w in &place_eq {
                        next.push(w*(E::ONE-z));
                        next.push(w*z);
                    }

                    place_eq=next;
                }

                assert_eq!(
                    place_eq.len(),
                    1_usize<<place_bits
                );

                let rows=(
                    model.rows as usize
                ).next_power_of_two();

                let mut weights=Vec::new();

                let mut covered=E::ZERO;

                let mut used=
                    vec![false;place_eq.len()];

                // Exactly wf_pending_row():
                // real places only, with digit weights
                // and the actual matrix row mapping.

                for run in &part.runs {
                    for i in 0..run.places {
                        let place=(
                            run.first_place+i
                        ) as usize;

                        assert!(!used[place]);

                        used[place]=true;

                        let w=place_eq[place];

                        covered+=w;

                        for (q,&digit) in
                            lookup.weights.iter()
                                .enumerate()
                        {
                            let row=(
                                run.first_row+i
                                +(q as u64)*run.stride
                            ) as usize;

                            assert!(
                                row < model.rows as usize
                            );

                            let digit=E::from_le_bytes(
                                &[
                                    digit.to_le_bytes(),
                                    [0_u8;8],
                                    [0_u8;8],
                                ].concat()
                            ).unwrap();

                            if !wf_only {weights.push((row,digit*w));}
                        }
                    }
                }

                let offset=E::from_le_bytes(
                    &[
                        (lookup.offset as u64)
                            .to_le_bytes(),
                        [0_u8;8],
                        [0_u8;8],
                    ].concat()
                ).unwrap();

                let correction=covered*offset;

                let matrix_target=
                    alpha-v.constant-correction;

                batt_targets.push(matrix_target);

                batt_row_weights.push(weights);

                // Every terminal key claim carries
                // precisely two index masks.
                // Materialized coefficients are
                // retained when alpha-K becomes K.

                let inherited:Vec<E>=v.coefficients
                    .values()
                    .copied()
                    .collect();

                assert_eq!(inherited.len(),2);


                for (slot,c) in &v.coefficients {

                }

                for &slot in v.coefficients.keys() {
                    let address=address_map[slot as usize];

                    assert_eq!(address.0,0);

                    batt_inherited_addresses.push(
                        address
                    );
                }

batt_inherited_masks.push(inherited);




                batt_points.push(key.rho.clone());

                // Preserve full key point in
                // canonical representation.

                batt_key_data.extend_from_slice(
                    &(key.rho.len() as u64)
                        .to_le_bytes()
                );

                for x in &key.rho {
                    batt_key_data.extend_from_slice(
                        &x.to_le_bytes()
                    );
                }

                batt_key_data.extend_from_slice(
                    &matrix_target
                        .to_le_bytes()
                );

                pending_keys.push_str(&format!(
                    "KEY\t{}\t{}\t{:?}\t{:?}\n",
                    l.name,j,alpha-v.constant,key.rho
                ));

                for (&slot,&coeff) in &v.coefficients {
                    let (oracle,address)=
                        address_map[slot as usize];

                    assert_eq!(oracle,0);

                    pending_keys.push_str(&format!(
                        "MASK\t{}\t{}\t{}\t{:?}\n",
                        l.name,j,address,E::ZERO-coeff
                    ));
                }
            }




            for (j,eq) in state.equations.iter()
                .enumerate()
            {
                // Insert the leaves claim BEFORE
                // the final Booleanity equation.

                if j+1==state.equations.len() {
                    let leaf=state.slots.materialize(
                        &leaves.pending_leaf.mask_part
                    ).unwrap();

                    bat_row_names.push_str(&format!(
                        "{}\t{}\tleaves\n",
                        bat_targets.len(),l.name
                    ));

                    bat_targets.push(
                        E::ZERO-leaf.constant
                    );
                }

                let row=state.slots
                    .materialize(eq).unwrap();

                bat_row_names.push_str(&format!(
                    "{}\t{}\taffine-{}\n",
                    bat_targets.len(),l.name,j
                ));

                bat_targets.push(E::ZERO-row.constant);
            }

            // The bit value at the random point
            // has its own linear evaluation claim.

            let bit_target=state.slots.public_part(
                &Affine::slot(leaves.bit_slot)
            ).unwrap();

            bat_row_names.push_str(&format!(
                "{}\t{}\tbit-at-point\n",
                bat_targets.len(),l.name
            ));

            bat_targets.push(bit_target);

            // The sum of all multiplicities is the
            // number of non-padding keys.

            let real_keys:u64=l.parts.iter()
                .map(|part| {
                    let used:u64=part.runs.iter()
                        .map(|r|r.places)
                        .sum();

                    used<<model.k_col
                })
                .sum();

            let count_target=E::from_le_bytes(
                &{
                    let mut bytes=[0_u8;24];

                    bytes[..8].copy_from_slice(
                        &real_keys.to_le_bytes()
                    );

                    bytes
                }
            ).unwrap();

            bat_row_names.push_str(&format!(
                "{}\t{}\tkey-count\n",
                bat_targets.len(),l.name
            ));

            bat_targets.push(count_target);

            assert_eq!(
                bat_targets.len()-first_row,
                state.equations.len()+3
            );



            final_slots+=state.next_slot as usize;
            final_equations+=state.equations.len();
            pending_leaves+=1;

            // The kept-map term remains outstanding:
            //
            // mask_part + array_scale * factor * b(z).
            //
            // It must be discharged against the
            // WF multiplicity oracle during IOPP.


        }









        let expected_levels:usize=model.lookups.iter().map(|l| l.d as usize+l.parts.iter().map(|p|(p.log_places+model.k_col) as usize).sum::<usize>()).sum();
        assert_eq!(total_levels,expected_levels);
        assert_eq!(final_slots as u64,model.own_masks+2*model.pending);
        assert_eq!(final_equations,total_equations+model.lookups.len());
        assert_eq!(pending_leaves,model.lookups.len());
        assert_eq!(leaf_values.len(),24*model.lookups.len());
        assert_eq!(key_values.len() as u64,24*model.pending);
        assert_eq!(endpoint_count as u64,2*model.pending);
        assert_eq!(physical_index,2*model.pending);
        assert_eq!(mapped_equations,final_equations);
        assert_eq!(wf_addresses.len() as u64,model.own_masks);
        assert_eq!(index_addresses.len() as u64,2*model.pending);
        assert_eq!(batt_targets.len() as u64,model.pending);
        assert_eq!(batt_points.len(),batt_targets.len());
        assert_eq!(batt_inherited_addresses.len(),index_addresses.len());
        println!("KEY_WF_LOOKUP_COUNTS levels={} equations={} masks={} endpoints={} ordinary_rows={}",total_levels,final_equations,model.own_masks,model.pending,ordinary_rows);

        {
            use flashprove_field::Ext3 as E;

            assert_eq!(bat_targets.len(),ordinary_rows);

            // Locate the two SEND answer rounds
            // that precede the first WF lookup.
            let sends:Vec<_>=c1.rounds.iter()
                .take(lookup_rounds[0] as usize-1)
                .filter(|r|r.name=="SEND answer")
                .collect();

            assert_eq!(sends.len(),2);

            let sample=sends[1];

            // The WF message has one OOD answer.
            // Its accompanying fresh fold mask
            // has no sample answer.

            assert_eq!(sample.message_bytes,24);

            let sample_end=sample.message_offset
                +sample.message_bytes;

            let sample_target=E::from_le_bytes(
                &proof[sample.message_offset..sample_end]
            ).unwrap();

            bat_row_names.push_str(&format!("{}\tWF\tSEND-sample\n",ordinary_rows));

            bat_targets.push(sample_target);

            assert_eq!(bat_targets.len(),ordinary_rows+1);

            let bat=c1.rounds.iter()
                .find(|r|r.round==bat_round)
                .unwrap();

            assert_eq!(bat.name,"BAT");

            let mut draw=c1.draw(bat.round).unwrap();

            let gamma=draw.extension().unwrap();

            let mut power=E::ONE;
            let mut target=E::ZERO;

            let mut bytes=Vec::new();

            for &value in &bat_targets {
                target+=power*value;
                power*=gamma;

                bytes.extend_from_slice(
                    &value.to_le_bytes()
                );
            }









            assert_eq!(coefficient_rows,ordinary_rows);

            // SEND: exact public sample form.
            //
            // Low coordinates index entries.
            // The highest coordinate selects
            // the main or mask table.

            let seeds:Vec<_>=c1.rounds.iter()
                .take(lookup_rounds[0] as usize-1)
                .filter(|r|r.name=="SEND seed")
                .collect();

            assert_eq!(seeds.len(),2);

            let seed=seeds[1];

            assert_eq!(seed.round,3);

            let mut draw=c1.draw(seed.round).unwrap();

            let mut z=Vec::<E>::new();

            for _ in 0..wf_cube.bits {
                z.push(draw.extension().unwrap());
            }

            let beta=draw.extension_nonzero().unwrap();

            assert_ne!(beta,E::ZERO);

            let top=wf_cube.bits as usize-1;
            let mut main_front=E::ONE-z[top];
            for &x in &z[wf_cube.main_bits as usize..top] {main_front*=E::ONE-x;}
            let mut mask_front=z[top];
            for &x in &z[wf_cube.mask_bits as usize..top] {mask_front*=E::ONE-x;}

            // Compute equality weights in
            // low-bit-first variable order.
            //
            // This builds the full vector in
            // O(N) extension-field operations.

            let equality=|point:&[E]| {
                let mut v=vec![E::ONE];

                for &x in point {
                    let n=v.len();

                    v.resize(2*n,E::ZERO);

                    for j in 0..n {
                        let a=v[j];

                        v[j]=a*(E::ONE-x);
                        v[j+n]=a*x;
                    }
                }

                v
            };

            let mut main_sample=equality(&z[..wf_cube.main_bits as usize]);

            let mut mask_sample=equality(&z[..wf_cube.mask_bits as usize]);

            assert_eq!(
                main_sample.len(),
                wf_main.len()
            );

            assert_eq!(
                mask_sample.len(),
                wf_mask.len()
            );

            let sum=|v:&[E]| {
                v.iter().fold(
                    E::ZERO,
                    |a,&b|a+b
                )
            };

            assert_eq!(sum(&main_sample),E::ONE);
            assert_eq!(sum(&mask_sample),E::ONE);

            for x in &mut main_sample {
                *x*=main_front;
            }

            for x in &mut mask_sample {
                *x*=mask_front;
            }

            assert_eq!(
                sum(&main_sample),
                main_front
            );

            assert_eq!(
                sum(&mask_sample),
                mask_front
            );

            // The unused eighth row is a
            // public zero row. It is not
            // part of the physical oracle.

            // Retain SEND tensor coefficients
            // on public zero rows, exactly as C++.
            // No physical mask entry is allocated
            // to these nonexistent rows.


            // SEND pad replacement:
            // the coefficient is beta, not
            // beta plus its equality weight.

            let pads=flashprove_iop::send::pad(&wf_codes,&wf_notice_shape)?;
            assert_eq!(pads.len(),1);
            assert_eq!(pads[0].part,flashprove_iop::relation::Part::Mask);
            let pad=pads[0].index as usize;
            assert_eq!(wf_mask[pad],E::ZERO);
            assert!(wf_addresses.iter().all(|&a|a!=pad as u64));

            mask_sample[pad]=beta;

            let power=bat_powers[ordinary_rows];

            assert_ne!(power,E::ZERO);

            // Save the independent SEND row.

            let export=|name:&str,v:&[E]| {
                let mut bytes=Vec::with_capacity(
                    v.len()*24
                );

                for x in v {
                    bytes.extend_from_slice(
                        &x.to_le_bytes()
                    );
                }


            };

            export(
                "FP_KEY_SEND_MAIN",
                &main_sample
            );

            export(
                "FP_KEY_SEND_MASK",
                &mask_sample
            );





            for (c,s) in wf_main.iter_mut()
                .zip(main_sample.iter())
            {
                *c+=power*(*s);
            }

            for (d,s) in wf_mask.iter_mut()
                .zip(mask_sample.iter())
            {
                *d+=power*(*s);
            }

            assert_eq!(
                wf_mask[pad],
                power*beta
            );

















            coefficient_rows+=1;

            assert_eq!(coefficient_rows,ordinary_rows+1);



            {
                use flashprove_iop::book::{
                    TreeBook,OracleNotice
                };

                use flashprove_iop::code::Codes;

                use flashprove_iop::relation::{
                    Statement,GroupRow
                };

                use flashprove_iop::shapes::OracleShape;

                use flashprove_iop::psc_session::PscSession;

                use flashprove_iop::send::{
                    self,SampleSeed
                };

                use flashprove_iop::tensor::{
                    Form,Tensor
                };

                use flashprove_iop::fold::FoldShape;

                use crate::request_start::{
                    NativeIoppConfig,
                    NativeIoppStage,
                    IoppBat
                };

                use flashprove_transcript::first_query::
                    parse_parameters;

                // The code registry is obtained from
                // previously validated native parameters.

                let parameter_bytes=p1_bytes.clone();

                let parameters=parse_parameters(
                    &parameter_bytes
                ).unwrap();

                let code_item=parameters.items.iter()
                    .find(|x|x.name=="codes")
                    .expect("KEY codes item");

                let codes=Codes::parse(
                    &code_item.value
                ).unwrap();

                let config=NativeIoppConfig {last:wf_stages.clone(),masks_ride:true,answers:samples};
                for stage in &config.last {
                    let c=&codes.base[stage.code as usize];
                    let d=&codes.mask[stage.mask_code as usize];
                    assert!(c.ok() && d.ok() && stage.h<=stage.k);
                }

                let mut session=PscSession::new(
                    Statement::new(codes.clone())
                );

                let mut book=TreeBook::new(0);

                let index_notice=OracleNotice {
                    shape:OracleShape {code:None,main_rows:0,main_deg:1,mask_rows:model.index_mask_rows,mask_code:Some(wf_lin.own_mask_code),answers:samples},leaf_class:0,
                };
                let wf_notice=OracleNotice {shape:wf_notice_shape,leaf_class:0};
                let rider_notice=OracleNotice {
                    shape:OracleShape {code:None,main_rows:0,main_deg:1,mask_rows:1_u64<<wf_first.h,mask_code:Some(wf_first.mask_code),answers:0},leaf_class:0,
                };

                let send_batches=vec![
                    vec![index_notice],
                    vec![wf_notice,rider_notice],
                ];

                let seed_rounds:Vec<_>=c1.rounds.iter()
                    .take(4)
                    .filter(|r|r.name=="SEND seed")
                    .map(|r|r.round)
                    .collect();

                assert_eq!(seed_rounds,vec![1,3]);

                for (batch,notices) in
                    send_batches.iter().enumerate()
                {
                    let first_tree=book.trees();

                    let ids=session.enter_send(
                        &mut book,
                        notices,
                    ).unwrap();

                    assert_eq!(
                        ids,
                        if batch==0 {
                            vec![0]
                        } else {
                            vec![1,2]
                        }
                    );

                    assert_eq!(
                        book.trees(),first_tree+1
                    );

                    let seed_round=seed_rounds[batch];

                    let record=&c1.rounds[
                        seed_round as usize-1
                    ];

                    let end=record.message_offset
                        +record.message_bytes;

                    assert_eq!(
                        &proof[record.message_offset..end],
                        c1.roots[first_tree].as_slice()
                    );

                    let shapes:Vec<_>=notices.iter()
                        .map(|n|n.shape)
                        .collect();

                    let (bits,samples)=send::seed_shape(
                        session.statement().codes(),
                        &shapes,
                    );

                    assert_eq!(samples,1);

                    let mut draw=c1.draw(seed_round)
                        .unwrap();

                    let z:Vec<E>=(0..bits)
                        .map(|_| {
                            draw.extension().unwrap()
                        })
                        .collect();

                    let beta=draw.extension_nonzero()
                        .unwrap();

                    let answer=&c1.rounds[
                        seed_round as usize
                    ];

                    assert_eq!(
                        answer.name,
                        "SEND answer"
                    );

                    let end=answer.message_offset
                        +answer.message_bytes;

                    let answers:Vec<E>=proof[
                        answer.message_offset..end
                    ].chunks_exact(24)
                        .map(|x| {
                            E::from_le_bytes(x).unwrap()
                        })
                        .collect();

                    assert_eq!(answers.len(),1);

                    session.admit_send(
                        &ids,
                        &[SampleSeed {z,beta}],
                        &answers
                    ).unwrap();


                }

                assert_eq!(book.trees(),2);

                assert_eq!(book.place(0).unwrap().tree,0);
                assert_eq!(book.place(1).unwrap().tree,1);
                assert_eq!(book.place(2).unwrap().tree,1);

                assert_eq!(book.place(1).unwrap().part,0);
                assert_eq!(book.place(2).unwrap().part,1);



                // Preserve both mask ledgers.
                //
                // The index ledger remains open:
                // BATT will consume 23 more entries.

                let index_capacity=
                    session.admit_send_masks(0)
                        .unwrap();

                let wf_capacity=
                    session.admit_send_masks(1)
                        .unwrap();

                assert!(u64::from(index_capacity)>=model.index_masks);
                assert_eq!(u64::from(wf_capacity),flashprove_iop::send::free_mask_entries(model.own_mask_rows,wf_mask_ell,samples));
                let nindex=2*model.pending as usize;
                let nwf=model.own_masks as usize;
                let index_alloc=session.take_masks(0,nindex).unwrap();
                let wf_alloc=session.take_masks(1,nwf).unwrap();
                assert_eq!(index_alloc.len(),nindex);
                assert_eq!(wf_alloc.len(),nwf);
                assert!(index_alloc.iter().zip(&index_addresses).all(|(a,&b)|a.oracle==0 && u64::from(a.index)==b));
                assert!(wf_alloc.iter().zip(&wf_addresses).all(|(a,&b)|a.oracle==1 && u64::from(a.index)==b));
                wf_index_ids=index_alloc.clone();
                assert_eq!(session.left(0).unwrap(),index_capacity-nindex as u32);
                assert_eq!(session.left(1).unwrap(),wf_capacity-nwf as u32);

                let group=session.new_group(
                    "KEY WF",
                    wf_first.code,wf_first.mask_code,
                ).unwrap();

                session.join(group,1,false)
                    .unwrap();

                // This diagnostic bypasses generic BAT:
                // the complete native BAT was already
                // reconstructed above.
                //
                // begin_run freezes the group and closes
                // its own ledger. It does not close the
                // independent index ledger.

                let input=session.begin_run(group)
                    .unwrap();

                assert_eq!(input.layout.k,wf_first.k);
                assert_eq!(input.layout.h,wf_first.h);
                assert_eq!(input.layout.log_ell,wf_main_ell.trailing_zeros());
                assert_eq!(input.layout.log_ell_zk,wf_mask_ell.trailing_zeros());
                assert_eq!(input.layout.members,vec![1]);
                assert_eq!(input.layout.main_first,vec![0]);
                assert_eq!(input.layout.mask_first,vec![0]);
                assert_eq!(session.left(0).unwrap(),index_capacity-nindex as u32);

                // Embed real main rows in the group cube, one compact tensor per row.
                let mut form=Form::default();
                let stride=1_usize<<wf_main_row_bits;
                for row in 0..model.main_rows as usize {
                    let mut tensor=Tensor::eq(&[],E::ONE);
                    for bit in 0..input.layout.k {
                        if (row>>bit)&1==0 {tensor.push(E::ONE,E::ZERO);} else {tensor.push(E::ZERO,E::ONE);}
                    }
                    tensor.push_dense(input.layout.log_ell);
                    let values:Vec<E>=(0..wf_main_ell as usize).map(|j|wf_main[row+j*stride]).collect();
                    tensor.set_values(std::sync::Arc::new(values),0);
                    form.add(tensor);
                }
                assert!(form.fits(input.layout.k+input.layout.log_ell));
                for j in 0..wf_main.len() {
                    let address=flashprove_iop::relation::group_index(j as u64,wf_main_row_bits,0,input.layout.k);
                    assert_eq!(form.at(address),wf_main[j]);
                }
                let mut group_mask=vec![E::ZERO;1_usize<<(input.layout.h+input.layout.log_ell_zk)];
                for (j,&v) in wf_mask.iter().enumerate() {
                    let address=flashprove_iop::relation::group_index(j as u64,wf_mask_row_bits,0,input.layout.h);
                    group_mask[address as usize]=v;
                }

                let fold_shape=FoldShape {
                    code:wf_first.code,
                    mask_code:wf_first.mask_code,
                    layout:input.layout,
                };

                #[cfg(test)]
                if wf_tamper {target+=E::ONE;println!("KEY_WF_TAMPER_APPLIED=PASS");}
                let row=GroupRow {
                    group,
                    c:form,
                    kept:Vec::new(),
                    d:group_mask,
                    target,
                };

                let mut stage=IoppBat {
                    session,
                    book,
                    request:config,
                    group,
                    carrying:1,
                    fresh_mask:2,
                    stage_index:0,
                    fold_shape,
                    row,
                    next_round:bat_round as usize+1,
                };



                let mut fold_notes=Vec::new();
                let mut cs_notes=Vec::new();

                for j in 0..wf_stage_count-1 {
                    let folded=stage.reduce_iopp_fold(
                        &proof,
                        &c1,
                    )?;

                    fold_notes.extend_from_slice(
                        &folded.single.target.to_le_bytes()
                    );



                    stage=folded.switch_iopp(
                        &proof,
                        &c1,
                    )?;

                    cs_notes.extend_from_slice(
                        &stage.row.target.to_le_bytes()
                    );


                }

                assert_eq!(stage.stage_index,wf_stage_count-1);
                let base_round=stage.next_round;
                assert!(base_round>bat_round as usize && base_round<=c1.rounds.len());

                let (settled_session,settled_book)=
                    stage.verify_iopp_base(
                        &proof,
                        &c1,
                    )?;

                assert_eq!(
                    settled_book.trees(),wf_stage_count+1
                );

                assert_eq!(
                    settled_session.left(0).unwrap(),
                    index_capacity-nindex as u32
                );
                assert_eq!(settled_session.left(1).unwrap(),0);
                println!("KEY_WF_ALGEBRAIC_DISCHARGE=PASS stages={} pending_matrix_claims={} index_masks_open={}",wf_stage_count,model.pending,settled_session.left(0).unwrap());
                // This test boundary cannot create a TestedTable. The full KEY path continues below.
                #[cfg(test)]
                if wf_only {return Ok(());}

                // The WF test is discharged.
                // The complete KEY is intentionally
                // NOT marked accepted.












                // BATT:
                // BAT-sigma followed by PSC
                // over the column variables.

                let k_col=model.k_col as usize;

                let nclaims=usize::try_from(model.pending).map_err(|_|"KEY: claim count")?;
                let ninherited=2*nclaims;
                let nfresh=1+2*k_col;
                let total_masks=ninherited+nfresh;
                assert_eq!(total_masks as u64,model.index_masks);
                assert_eq!(batt_targets.len(),nclaims);
                assert_eq!(batt_points.len(),nclaims);
                let sigma_round=c1.rounds.len().checked_sub(k_col+4).ok_or("KEY: BATT suffix length")?;

                assert_eq!(
                    c1.rounds[sigma_round-1].name,
                    "BAT-sigma"
                );

                let x=c1.draw(sigma_round as u64)
                    .unwrap()
                    .extension().unwrap();

                let mut power=E::ONE;

                let mut chi=Vec::new();

                let mut batt_target=E::ZERO;

                for &v in &batt_targets {
                    chi.push(power);
                    batt_target+=power*v;
                    power*=x;
                }





                // PSC epsilon message:
                // hiding-polynomial sum.

                let epsilon_round=sigma_round+1;

                let record=&c1.rounds[
                    epsilon_round-1
                ];

                assert_eq!(
                    record.name,"PSC epsilon"
                );

                let end=record.message_offset
                    +record.message_bytes;

                let raw=&proof[
                    record.message_offset..end
                ];

                assert!(raw.len()>=24);

                let hiding_sum=E::from_le_bytes(
                    &raw[raw.len()-24..]
                ).unwrap();

                let eps=c1.draw(
                    epsilon_round as u64
                ).unwrap()
                    .extension().unwrap();

                let mut running=
                    hiding_sum+eps*batt_target;

                let mut gamma=Vec::new();

                let mut hp_coefficients=Vec::new();

                let two=E::ONE+E::ONE;


                // PSC and FOLD use different
                // omitted-coefficient conventions.
                //
                // Reuse native Weight::plain
                // rather than FOLD's recurrence.

                let weight=
                    flashprove_iop::psc::Weight::plain(3).unwrap();

                for j in 0..k_col {
                    let r=epsilon_round+1+j;

                    let rec=&c1.rounds[r-1];

                    assert_eq!(
                        rec.name,"PSC round"
                    );

                    assert_eq!(
                        rec.message_bytes,48
                    );

                    let end=rec.message_offset
                        +rec.message_bytes;

                    let raw=&proof[
                        rec.message_offset..end
                    ];

                    let sent=[
                        E::from_le_bytes(
                            &raw[..24]
                        ).unwrap(),

                        E::from_le_bytes(
                            &raw[24..]
                        ).unwrap(),
                    ];

                    let g=c1.draw(r as u64)
                        .unwrap()
                        .extension().unwrap();

                    let q=weight.complete(
                        &sent,running
                    ).unwrap();

                    assert_eq!(q.len(),3);

                    running=q[0]+q[1]*g+q[2]*g*g;

                    gamma.push(g);

                    hp_coefficients.push(
                        (q[0],q[2])
                    );


                }

                assert_eq!(gamma.len(),k_col);

                // No PSC Y or values round:
                // all eight maps are kept.

                let next=epsilon_round+1+k_col;

                assert_eq!(next+2,c1.rounds.len());

                assert_eq!(
                    c1.rounds[next-1].name,
                    "SEND seed"
                );

                let equality=|a:&[E],b:&[E]| {
                    assert_eq!(a.len(),b.len());

                    a.iter().zip(b)
                        .fold(
                            E::ONE,
                            |v,(&x,&y)| {
                                v*(
                                    x*y
                                    +(E::ONE-x)
                                     *(E::ONE-y)
                                )
                            }
                        )
                };

                // Product-tree points are
                // stored high-bit-first.
                //
                // Column variables are the
                // low 11 variables.
                //
                // Convert them to the
                // upstream low-bit-first order.

                let mut coefficients=Vec::new();

                for (j,point) in
                    batt_points.iter().enumerate()
                {
                    let psi:Vec<E>=point.iter()
                        .rev()
                        .take(k_col)
                        .copied()
                        .collect();

                    assert_eq!(psi.len(),k_col);

                    let a=
                        eps*chi[j]
                        *equality(&psi,&gamma);

                    coefficients.push(a);


                }

                // Preserve the live index ledger
                // and allocate BATT's 23 masks.

                let mut settled_session=
                    settled_session;

                let fresh=settled_session
                    .take_masks(0,nfresh)
                    .unwrap();

                assert_eq!(fresh.len(),nfresh);

                assert_eq!(
                    settled_session.left(0).unwrap(),
                    index_capacity-total_masks as u32
                );

                let export=|name:&str,v:&[E]| {
                    let mut data=Vec::new();

                    for x in v {
                        data.extend_from_slice(
                            &x.to_le_bytes()
                        );
                    }


                };

                export(
                    "FP_KEY_BATT_GAMMA",
                    &gamma
                );

                export(
                    "FP_KEY_BATT_COEFFICIENTS",
                    &coefficients
                );

                export(
                    "FP_KEY_BATT_VALUES",
                    &[
                        batt_target,
                        eps,
                        running,
                    ]
                );











                // Reconstruct BATT's hiding-polynomial
                // coefficient vector using the existing
                // native PSC implementation.

                let vars:Vec<_>=(0..k_col)
                    .map(|_| {
                        flashprove_iop::psc::Weight::plain(3)
                            .unwrap()
                    })
                    .collect();

                let hp=flashprove_iop::psc::hp_form(
                    &vars,
                    &gamma,
                ).unwrap();

                assert_eq!(hp.len(),nfresh);



                export(
                    "FP_KEY_BATT_HP_FORM",
                    &hp
                );









                // Aggregate all eight matrix
                // weight vectors.

                assert_eq!(batt_row_weights.len(),nclaims);
                let rows=(model.rows as usize).next_power_of_two();
                let mut aggregated=vec![E::ZERO;rows];
                for (j,weights) in batt_row_weights.into_iter().enumerate() {
                    for (row,w) in weights {
                        aggregated[row]+=coefficients[j]*w;
                    }
                }

                export(
                    "FP_KEY_BATT_MATRIX_WEIGHTS",
                    &aggregated
                );





                // BATT mask terms appear in
                // reference order:
                // fresh 23, inherited 16.


                // Upstream psc_rows():
                //
                // psis = eps * product_t psi_t(gamma_t)
                //
                // Weight::plain(3) uses psi_t(X)=X.

                let gamma_product=gamma.iter()
                    .fold(
                        E::ONE,
                        |acc,&g| acc*g
                    );

                let inherited_multiplier=
                    eps*gamma_product;

                export(
                    "FP_KEY_BATT_GAMMA_PRODUCT",
                    &[gamma_product]
                );





                let mut mask_form=hp.clone();

                for j in 0..nclaims {
                    for &m in &batt_inherited_masks[j] {


                        mask_form.push(inherited_multiplier*chi[j]*m);
                    }
                }

                assert_eq!(mask_form.len(),total_masks);

                let mut inherited_raw=Vec::new();

                for claim in &batt_inherited_masks {
                    inherited_raw.extend_from_slice(
                        claim
                    );
                }

                export(
                    "FP_KEY_BATT_INHERITED_RAW",
                    &inherited_raw
                );

                export(
                    "FP_KEY_BATT_CHI",
                    &chi
                );


                export(
                    "FP_KEY_BATT_MASK_FORM",
                    &mask_form
                );

                // Export in physical index-address
                // order as well.

                let bits=settled_session.statement().table_bits(0,flashprove_iop::relation::Part::Mask);
                let mut physical=vec![E::ZERO;1_usize.checked_shl(bits).ok_or("KEY: mask cube overflow")?];
                for (j,id) in fresh.iter().enumerate() {
                    assert_eq!(id.oracle,0);
                    *physical.get_mut(id.index as usize).ok_or("KEY: fresh mask outside cube")?=mask_form[j];
                }
                for (j,&(oracle,address)) in batt_inherited_addresses.iter().enumerate() {
                    assert_eq!(oracle,0);
                    *physical.get_mut(address as usize).ok_or("KEY: inherited mask outside cube")?=mask_form[nfresh+j];
                }

                export(
                    "FP_KEY_BATT_PHYSICAL_MASK",
                    &physical
                );










                // D9-C6.18b:
                // Native KEY BATT -> native LIN FIRST.
                //
                // No BATT coefficient is loaded from
                // the independent reference export.

                use crate::model_weight_pending::{
                    BattPending,
                    admit_lin_first,
                };

                use flashprove_iop::psc_relations::MaskTerm;
                use flashprove_iop::shapes::LinShape;

                let once_parameters = p1_bytes.clone();

                let parsed =
                    flashprove_transcript::first_query
                        ::parse_parameters(
                            &once_parameters
                        ).unwrap();

                let mut shapes=parsed.items.iter()
                    .filter(|i|
                        i.name=="the test on the table"
                    );

                let shape=LinShape::parse(
                    &shapes.next().unwrap().value
                ).unwrap();

                assert!(shapes.next().is_none());

                let logical_rows=
                    shape.matrix_rows as usize;

                assert_eq!(
                    aggregated.len(),
                    1_usize << shape.k_row()
                );

                assert!(
                    logical_rows<=aggregated.len()
                );

                assert!(
                    aggregated[logical_rows..]
                        .iter()
                        .all(|&v|v==E::ZERO)
                );

                let weights=
                    aggregated[..logical_rows].to_vec();

                assert_eq!(
                    gamma.len(),
                    shape.k_col() as usize
                );

                // BATT's independently verified order:
                // fresh indices 16..39,
                // inherited indices 0..16.

                let mut masks=Vec::new();

                for (j,&id) in fresh.iter().enumerate() {
                    assert_eq!(id.oracle,0);
                    assert_eq!(id.index as usize,ninherited+j);

                    masks.push(MaskTerm {
                        id,
                        coeff:mask_form[j],
                    });
                }

                // The 16 inherited entries were
                // already consumed by WF.
                // Do not allocate them a second time.
                //
                // Their addresses are the verified
                // initial index-ledger prefix.


                assert_eq!(wf_index_ids.len(),ninherited);

                assert_eq!(
                    batt_inherited_addresses.len(),
                    ninherited
                );

                let mut inherited_seen=
                    std::collections::BTreeSet::new();

                for (j,&(oracle,address)) in
                    batt_inherited_addresses.iter()
                        .enumerate()
                {
                    let mut found=wf_index_ids.iter()
                        .filter(|id|
                            id.oracle==oracle
                            &&id.index as u64==address
                        );

                    let id=*found.next()
                        .ok_or(
                            "KEY: inherited mask not allocated"
                        )?;

                    if found.next().is_some()
                        ||!inherited_seen.insert(
                            (id.oracle,id.index)
                        )
                    {
                        return Err(
                            "KEY: duplicate inherited mask"
                                .into()
                        );
                    }

                    masks.push(MaskTerm {
                        id,
                        coeff:mask_form[nfresh+j],
                    });
                }

                assert_eq!(inherited_seen.len(),ninherited);

                println!(
                    "KEY_WF_ALLOCATED_MASK_IDS_PRESERVED={}/{}",ninherited,ninherited
                );

                println!(
                    "KEY_BATT_FRESH_MASK_IDS_PRESERVED={}/{}",nfresh,nfresh
                );

                println!(
                    "KEY_LIN_MASK_PROVENANCE={}/{}",total_masks,total_masks
                );


                assert_eq!(masks.len(),total_masks);

                for m in &masks {
                    assert_eq!(m.id.oracle,0);

                    assert_eq!(
                        m.coeff,
                        physical[m.id.index as usize]
                    );
                }

                let mut settled_book=settled_book;

                assert_eq!(
                    settled_session.left(0).unwrap(),
                    index_capacity-total_masks as u32
                );

                #[cfg(test)]
                if lin_tamper {running+=E::ONE;println!("KEY_BATT_TARGET_TAMPER=PASS");}
                let claim=BattPending {
                    point:gamma.clone(),
                    weights,
                    masks,
                    target:running,
                    next_round:next,
                };





                let lin=admit_lin_first(
                    &proof,
                    &c1,
                    &once_parameters,
                    &mut settled_session,
                    &mut settled_book,
                    claim,
                )?;
                println!("KEY_BATT_LIN_FIRST=PASS claims={nclaims} fresh_masks={nfresh} total_masks={total_masks}");

                assert_eq!(
                    settled_session.left(0).unwrap(),
                    index_capacity-total_masks as u32
                );

                assert_eq!(
                    lin.claim.target,
                    running
                );

                assert_eq!(
                    lin.claim.masks.len(),
                    total_masks
                );

                assert_eq!(
                    settled_book.trees(),
                    c1.roots.len()
                );

                assert!(
                    settled_session
                        .statement()
                        .checked_group(lin.group)
                        .unwrap()
                        .members
                        .contains(&0)
                );

                assert!(
                    c1.seal.is_some()
                );









                assert!(key_lin_live.is_none());

                key_lin_live=Some((
                    lin,
                    settled_session,
                    settled_book,
                ));











            }



            let write_vector=|name:&str,v:&[E]| {
                let mut bytes=Vec::with_capacity(
                    v.len()*24
                );

                for &x in v {
                    bytes.extend_from_slice(
                        &x.to_le_bytes()
                    );
                }


            };

            write_vector(
                "FP_KEY_WF_MAIN_COEFFICIENTS",
                &wf_main
            );

            write_vector(
                "FP_KEY_WF_MASK_COEFFICIENTS",
                &wf_mask
            );
























        }








        let seal1=c1.seal.expect("one-time seal");

        let (broot,place,used)=binding_root(
            &proof[c1.end..],
            binding,
            &configuration,
            &seal1,
        ).unwrap();

        assert_eq!(place,0);
        assert_eq!(used,48);




        let statement2=crate::native_statement
            ::derive_shared(&table_item,&broot)
            .unwrap();

        let c2=walk_chain(
            &proof,
            c1.end+used,
            &ChainInputs {
                label:SHARED,
                plan:&p2,
                parameters_digest:pd2,
                statement:&statement2,
                configuration,
                schedule:&schedule,
                given_salt:Some(broot),
                table_root:Some(root),
                follows:&[],
            },
            &mut session,
        ).map_err(|e|format!("KEY shared replay: {e:?}"))?;

        assert_eq!(c2.rounds.len() as u64,p2.rounds.iter().map(|r|r.count as u64).sum::<u64>());
        assert_eq!(c2.roots.len() as u64,p2.rounds.iter().map(|r|r.roots as u64*r.count as u64).sum::<u64>());
        assert_eq!(c2.openings.len(),schedule.for_chain(SHARED).map(|(_,v)|v.len()).sum::<usize>());





        // D9-C6.19b.3:
        // Native shared LIN authentication.
        // The original c2 replay is unchanged.

        let (
            key_lin_first,
            mut key_lin_session,
            mut key_lin_book,
        ) = key_lin_live.take()
            .expect("missing native KEY LIN first state");

        assert_eq!(c2.label,SHARED);
        assert_eq!(c2.rounds.len() as u64,p2.rounds.iter().map(|r|r.count as u64).sum::<u64>());
        assert_eq!(c2.roots.len() as u64,p2.rounds.iter().map(|r|r.roots as u64*r.count as u64).sum::<u64>());
        assert_eq!(c2.openings.len(),schedule.for_chain(SHARED).map(|(_,v)|v.len()).sum::<usize>());

        let remaining_before_shared=key_lin_session.left(0)?;
        assert_eq!(key_lin_first.claim.masks.len() as u64,model.index_masks);

        assert_eq!(
            key_lin_book.trees(),
            c1.roots.len()
        );

        let key_shared_parameters =
            p2_bytes.clone();

        let key_shared_ctx =
            crate::shared_chain
                ::verify_shared_chain_context(
                    &proof,
                    &c2,
                    root,
                    &key_shared_parameters,
                    &statement2,
                )?;
        assert_eq!(key_lin_session.left(0)?,remaining_before_shared);
        println!("KEY_LIN_SHARED=PASS");

        assert_eq!(
            key_shared_ctx.shape.to_bytes(),
            key_lin_first.shape.to_bytes()
        );

        assert_eq!(
            c2.seal,
            Some(key_shared_ctx.seal)
        );

        key_shared_ctx.statement
            .require_all_tested()
            .unwrap();











        // Export native notes themselves.
        // Reference bytes are not used to construct them.

        {
            let mut notes=key_shared_ctx.notes.clone();

            notes.sort_by_key(|n|n.0);

            assert_eq!(notes.len(),45+8*(wf_lin.test_u.len()+wf_lin.test_omega.len()-6));

            let mut bytes=Vec::new();
            let mut labels=String::new();

            for (index,label,value) in notes {
                bytes.extend_from_slice(
                    &value.to_le_bytes()
                );

                labels.push_str(
                    &format!(
                        "{}\t{}\n",
                        index,label
                    )
                );
            }






        }





        let seal2=c2.seal.expect("shared seal");

        let statement3=crate::native_statement
            ::derive_second(&seal1,&seal2)
            .unwrap();

        let c3=walk_chain(
            &proof,
            c2.end,
            &ChainInputs {
                label:SECOND,
                plan:&p3,
                parameters_digest:pd3,
                statement:&statement3,
                configuration,
                schedule:&schedule,
                given_salt:None,
                table_root:Some(root),
                follows:&[&c1,&c2],
            },
            &mut session,
        ).map_err(|e|format!("KEY second replay: {e:?}"))?;

        assert_eq!(c3.rounds.len() as u64,p3.rounds.iter().map(|r|r.count as u64).sum::<u64>());
        assert_eq!(c3.roots.len() as u64,p3.rounds.iter().map(|r|r.roots as u64*r.count as u64).sum::<u64>());
        assert_eq!(c3.openings.len(),schedule.for_chain(SECOND).map(|(_,v)|v.len()).sum::<usize>());

if c3.end != proof.len() {
    return Err(format!(
        "KEY: incomplete proof consumption: consumed={}, supplied={}",
        c3.end,
        proof.len()
    ));
}






        // D9-C6.20a:
        // Complete native LIN authentication.

        assert_eq!(c3.label,SECOND);
        assert_eq!(c3.rounds.len() as u64,p3.rounds.iter().map(|r|r.count as u64).sum::<u64>());
        assert_eq!(c3.roots.len() as u64,p3.rounds.iter().map(|r|r.roots as u64*r.count as u64).sum::<u64>());

        let key_lin_second =
            crate::model_weight_pending
                ::admit_lin_second(
                    &mut key_lin_session,
                    &mut key_lin_book,
                    &key_lin_first,
                    &key_shared_ctx,
                    &c1,
                    &c2,
                    &c3,
                )?;





        crate::model_weight_pending
            ::verify_lin_final_iopp(
                &proof,
                &mut key_lin_session,
                &mut key_lin_book,
                &key_lin_first,
                &key_lin_second,
                &c1,
                &c3,
            )?;
        println!("KEY_LIN_SECOND=PASS");


        key_lin_session.require_all_tested()?;
        println!("KEY_COMPLETE_ALGEBRA=PASS");

        if c3.end != proof.len() {
            return Err(
                "KEY: incomplete proof consumption".into()
            );
        }

        Ok(())
    }


#[cfg(test)]
mod mig01_link_corpus {
    use super::*;

    #[test]
    #[ignore = "requires SHA256-checked pinned upstream corpus"]
    fn link_all_four_profiles() {
        use crate::native_model_identity::{configuration, public_shape, read_unproved_table, identify_anchor, TableRole};
        use crate::native_link_public::{admit_joint_bat, finish_link_iopp};
        let root=std::path::PathBuf::from(std::env::var_os("FP_LINK_FIXTURES").expect("fixture directory"));
        for name in ["full-size","full-size-clipped-gap","accepted-proof","accepted-proof-clipped-gap"] {
            let f=root.join(name);
            let read=|p:&str|std::fs::read(f.join(p)).unwrap_or_else(|e|panic!("{name}: {p}: {e}"));
            let policy=read("config/policy.txt");
            let layout=read("config/layout.txt");
            let scales=read("config/KL.bin");
            let key=read("ivk/key.bin");
            let link=read("ivk/leaf/0.bin");
            let id=read("ID.txt");
            let id=std::str::from_utf8(&id).unwrap().trim();
            assert_eq!(id.len(),64);
            let mut expected=[0u8;32];
            for (i,x) in expected.iter_mut().enumerate(){*x=u8::from_str_radix(&id[2*i..2*i+2],16).unwrap();}
            let config=configuration(&policy,&layout,&scales).unwrap();
            let table=read_unproved_table(&key,TableRole::Anchor,config,public_shape(&policy).unwrap()).unwrap();
            let identified=identify_anchor(table,&expected).unwrap();
            // TEST ONLY: the anchor is identified, not KEY-verified. Never export this
            // constructor or call global acceptance in this test. Isolates LINK as a
            // conditional relation on the pinned anchor while full-size KEY is open.
            let anchor=TestedTable{anchor:identified,configuration:config};
            println!("MIG01_LINK_START={name}");
            let live=admit_joint_bat(&anchor,&link,&policy,&layout,&scales)
                .unwrap_or_else(|e|panic!("{name}: LINK replay/BAT: {e}"));
            finish_link_iopp(live,&link).unwrap_or_else(|e|panic!("{name}: LINK IOPP: {e}"));
            println!("MIG01_LINK_CONDITIONAL_PASS={name}");
            let mut bad=link.clone(); *bad.last_mut().unwrap()^=1;
            match admit_joint_bat(&anchor,&bad,&policy,&layout,&scales) {
                Err(e)=>println!("MIG01_LINK_NEGATIVE_PASS={name} reason={e}"),
                Ok(live)=>match finish_link_iopp(live,&bad) {
                    Err(e)=>println!("MIG01_LINK_NEGATIVE_PASS={name} reason={e}"),
                    Ok(())=>panic!("{name}: altered LINK accepted"),
                },
            }
        }
    }
}

#[cfg(test)]
mod mig01_wf_corpus {
    use super::*;
    #[test]
    #[ignore="requires pinned upstream proof corpus"]
    fn wf_algebra_all_profiles() {
        let base=std::path::PathBuf::from(std::env::var_os("FP_KEY_FIXTURES").expect("fixture directory"));
        for name in ["full-size","full-size-clipped-gap","accepted-proof","accepted-proof-clipped-gap"] {
            println!("MIG01_WF_START={name}");
            let f=base.join(name);
            let read=|p:&str|std::fs::read(f.join(p)).unwrap_or_else(|e|panic!("{name}: {p}: {e}"));
            let (policy,layout,scales,key)=(read("config/policy.txt"),read("config/layout.txt"),read("config/KL.bin"),read("ivk/key.bin"));
            let id=read("ID.txt");let id=std::str::from_utf8(&id).unwrap().trim();assert_eq!(id.len(),64);
            let mut expected=[0u8;32];for(i,x)in expected.iter_mut().enumerate(){*x=u8::from_str_radix(&id[2*i..2*i+2],16).unwrap();}
            let native=crate::native_key_inputs::derive(&policy,&layout,&scales).unwrap();
            let schedule=crate::native_key_schedule::derive(&policy,&native).unwrap();
            verify_key_in_memory_impl(key.clone(),policy.clone(),layout.clone(),scales.clone(),native.once.clone(),native.shared.clone(),native.second.clone(),schedule.clone(),expected,true,false,false)
                .unwrap_or_else(|e|panic!("{name}: isolated WF algebra: {e}"));
            println!("MIG01_WF_ALGEBRA_PASS={name}");
            if name=="full-size" || name=="accepted-proof" {
                let bad=verify_key_in_memory_impl(key,policy,layout,scales,native.once,native.shared,native.second,schedule,expected,true,true,false)
                    .expect_err("perturbed WF BAT target accepted");
                assert_eq!(bad,"BASE: masked linear relation mismatch","unexpected failure of perturbed WF relation");
                println!("MIG01_WF_ALGEBRA_NEGATIVE_PASS={name} reason={bad}");
            }
        }
    }
}

#[cfg(test)]
mod mig01_complete_key_corpus {
    use super::*;
    #[test]
    #[ignore="requires pinned upstream proof corpus"]
    fn complete_key_all_profiles() {
        let base=std::path::PathBuf::from(std::env::var_os("FP_KEY_FIXTURES").expect("fixture directory"));
        for name in ["full-size","full-size-clipped-gap","accepted-proof","accepted-proof-clipped-gap"] {
            println!("MIG01_COMPLETE_KEY_START={name}");
            let f=base.join(name);
            let read=|p:&str|std::fs::read(f.join(p)).unwrap_or_else(|e|panic!("{name}: {p}: {e}"));
            let (policy,layout,scales,key)=(read("config/policy.txt"),read("config/layout.txt"),read("config/KL.bin"),read("ivk/key.bin"));
            let id=read("ID.txt");let id=std::str::from_utf8(&id).unwrap().trim();assert_eq!(id.len(),64);
            let mut expected=[0u8;32];for(i,x)in expected.iter_mut().enumerate(){*x=u8::from_str_radix(&id[2*i..2*i+2],16).unwrap();}
            let anchor=verify_key(&key,&policy,&layout,&scales,expected).unwrap_or_else(|e|panic!("{name}: complete KEY: {e:?}"));
            assert_eq!(anchor.identity(),expected);
            let link=read("ivk/leaf/0.bin");
            let leaf=crate::native_link_public::verify_leaf(&anchor,&link,&policy,&layout,&scales).unwrap_or_else(|e|panic!("{name}: authenticated LINK: {e}"));
            assert_eq!(leaf.configuration(),anchor.configuration());
            assert_eq!(leaf.anchor_identity(),expected);
            println!("MIG01_KEY_AND_LINK_AUTHENTICATED={name}");
            if name=="full-size" {
                let native=crate::native_key_inputs::derive(&policy,&layout,&scales).unwrap();
                let schedule=crate::native_key_schedule::derive(&policy,&native).unwrap();
                let err=verify_key_in_memory_impl(key.clone(),policy.clone(),layout.clone(),scales.clone(),native.once,native.shared,native.second,schedule,expected,false,false,true)
                    .expect_err("perturbed BATT residual accepted");
                assert_eq!(err,"LIN FINAL: BASE linear authentication failed");
                println!("MIG01_KEY_BATT_ALGEBRA_NEGATIVE={name} reason={err}");
            }
            let mut bad=key.clone();*bad.last_mut().unwrap()^=1;
            match verify_key(&bad,&policy,&layout,&scales,expected) {
                Err(KeyVerificationError::Rejected(e))=>println!("MIG01_COMPLETE_KEY_NEGATIVE={name} reason={e}"),
                Err(e)=>panic!("{name}: unexpected rejection class {e:?}"),
                Ok(_)=>panic!("{name}: mutated KEY accepted"),
            }
        }
    }
}
