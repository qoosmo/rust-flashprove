//! Autonomous first-chain parameter generation.
//!
//! Inputs: the admitted public configuration and
//! the request token.
//!
//! No reference Parameters, rounds, Codes,
//! BoundRequest, LinShape or layout bytes enter
//! this constructor.

use flashprove_transcript::first_query::Item;

use crate::{
    native_first_metadata::{
        FirstHeader,
        SegmentTopology,
        configuration_item,
        pending_rows_item,
    },
    native_code_inventory::{
        construct_from_policy,
        native_lin_shape,
    },
    native_request_packing::{
        LayoutLines,
        RequestCodeAllocation,
        native_bound_request,
        native_array_inventory_with_scales,
        pack_messages,
        pack_arrays,
    },
    native_first_composition::compose_first_chain,
    native_parameters::encode_parameters,
};

#[derive(Debug)]
pub struct AutonomousFirstParameters {
    pub bytes:Vec<u8>,
    pub rounds:usize,
    pub items:usize,
    pub metadata_bytes:usize,
    pub model_records:usize,
    pub frame_records:usize,
    pub suffix_records:usize,
    pub callbacks:usize,
    pub sigma_rows:u64,
}

pub fn generate(
    policy:&[u8],
    layout_bytes:&[u8],
    scales:&[u8],
    token:u32,
)->Result<AutonomousFirstParameters,String> {

    // 1. Header and public configuration.
    let header=FirstHeader::from_policy(policy)?;

    let topology=SegmentTopology::from_policy(
        policy
    )?;

    let configuration=configuration_item(
        policy,layout_bytes,scales
    )?;

    let lines=LayoutLines::parse(
        layout_bytes
    )?;

    // 2. Recorded table, REQ/LIN numerical sizing,
    // canonical codes and LIN structural metadata.
    let native=construct_from_policy(
        policy,layout_bytes
    )?;

    let lin=native_lin_shape(&native)?;

    let request=native_bound_request(
        policy,
        &lines,
        RequestCodeAllocation {
            first_main:native.req_ids[0].code,
            first_mask:native.req_ids[0].mask_code,
            rider_mask:lin.own_mask_code,
            rider_rows:native.geometry.rider_rows,
            rider_class:1,
        },
        native.geometry.table.samples,
    )?;

    request.validate_codes(&native.codes)
        .map_err(|e|e.to_string())?;

    if request.last!=native.req_ids {
        return Err(
            "canonical request stages mismatch".into()
        );
    }

    // 3. Native physical layout.
    let packed=pack_messages(
        &topology,
        &lines,
        native.req_ids[0].code,
        native.req_ids[0].mask_code,
        native.geometry.table.samples,
    )?;

    let declarations=native_array_inventory_with_scales(
        policy,scales,token
    )?;

    let physical=pack_arrays(&packed,&lines,&declarations)?;

    physical.validate(
        &packed.shape,
        &native.codes,
    ).map_err(|e|e.to_string())?;

    // 4. Independently compose all first-chain
    // protocol rounds.
    let composition=compose_first_chain(
        policy,
        scales,
        &request,
        &native.codes,
        &lin,
        token,
        header.samples,
        topology.pending_rows,
    )?;

    if composition.codes.to_bytes()
        !=native.codes.to_bytes()
    {
        return Err(
            "first composition changed canonical codes"
                .into()
        );
    }

    let rounds=composition.rounds.len();

    // 5. Exact upstream metadata item order.
    let item=|name:&str,value:Vec<u8>| Item {
        name:name.into(),
        value,
    };

    let items=vec![
        configuration,

        item(
            "codes",
            native.codes.to_bytes(),
        ),

        item(
            "the test on the table",
            lin.to_bytes(),
        ),

        item(
            "request's shape",
            request.to_bytes(),
        ),

        item(
            "layout",
            physical.to_bytes(),
        ),

        topology.identifiers_item()?,

        pending_rows_item(policy)?,

        native.geometry.table.binding_item()?,
    ];

    let metadata_bytes=items.iter()
        .map(|x|x.value.len())
        .sum::<usize>();

    let item_count=items.len();

    // 6. Serialize the completely native object.
    let parameters=header.parameters(composition.rounds,items);

    let bytes=encode_parameters(&parameters).map_err(|e|e.to_string())?;

    Ok(AutonomousFirstParameters {
        bytes,
        rounds,
        items:item_count,
        metadata_bytes,
        model_records:composition.model_records,
        frame_records:composition.frame_records,
        suffix_records:composition.suffix_records,
        callbacks:composition.callbacks,
        sigma_rows:composition.sigma_rows,
    })
}

/// Independently generated inference parameters.
/// No externally serialized transcript parameters enter
/// this construction.
#[derive(Debug)]
pub struct NativeInferenceParameters {
    pub first: Vec<u8>,
    pub shared: Vec<u8>,
    pub second: Vec<u8>,
}

/// Construct all three inference transcript descriptions
/// from the configuration and output token.
pub fn generate_all(
    policy: &[u8],
    layout: &[u8],
    scales: &[u8],
    token: u32,
) -> Result<NativeInferenceParameters, String> {

    let first = generate(
        policy, layout, scales, token
    )?;

    let native = construct_from_policy(
        policy, layout
    )?;

    let shape = native_lin_shape(&native)?;

    let text = std::str::from_utf8(policy)
        .map_err(|e| e.to_string())?;

    let settings =
        crate::native_code_inventory::joint_settings(
            text,
            &native.geometry,
            native.table_columns,
        )?;

    let configuration =
        crate::native_model_identity::configuration(
            policy, layout, scales
        )?;

    let codes_item = native.codes.to_bytes();
    let shape_item = shape.to_bytes();

    let shared =
        crate::native_shared_plan::shared_parameter_bytes(
            configuration,
            &native.codes,
            &shape,
            &settings.shared,
            &native.folded,
            &native.omega,
            &codes_item,
            &shape_item,
        )?;

    let second =
        crate::native_stage_sizing::second_bytes_from_sized_test(
            configuration,
            &settings.own,
            &native.own,
        )?;

    Ok(NativeInferenceParameters {
        first: first.bytes,
        shared,
        second,
    })
}
