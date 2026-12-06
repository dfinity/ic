use std::time::SystemTime;

use crate::{
    common::LOG_PREFIX, mutations::node_management::common::get_node_operator_record,
    node_registration_approvals::approve_node_registration, registry::Registry,
};
#[cfg(target_arch = "wasm32")]
use dfn_core::println;
use ic_base_types::{NodeId, PrincipalId};
use ic_nervous_system_time_helpers::now_system_time;
pub use ic_registry_canister_api::ApproveAddNodePayload;

impl Registry {
    /// Approves `payload.node_id` for the calling node operator, so that the
    /// node can send `add_node` itself; see `AddNodePayload::node_operator_id`.
    /// Fails unless the caller is a node operator.
    pub fn do_approve_add_node(&self, payload: ApproveAddNodePayload) -> Result<(), String> {
        let caller_id = dfn_core::api::caller();
        println!("{LOG_PREFIX}do_approve_add_node started: {payload:?} caller: {caller_id}");
        self.do_approve_add_node_(payload, caller_id, now_system_time())
    }

    fn do_approve_add_node_(
        &self,
        payload: ApproveAddNodePayload,
        caller_id: PrincipalId,
        now: SystemTime,
    ) -> Result<(), String> {
        // Validate request.
        let Some(node_id) = payload.node_id else {
            return Err(format!(
                "{LOG_PREFIX}do_approve_add_node: The payload must specify node_id."
            ));
        };
        let node_id = NodeId::from(node_id);

        // Authorize caller.
        get_node_operator_record(self, caller_id).map_err(|err| {
            format!("{LOG_PREFIX}do_approve_add_node: Aborting node approval: {err}")
        })?;

        approve_node_registration(caller_id, node_id, now);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        common::test_helpers::invariant_compliant_registry,
        node_registration_approvals::{
            APPROVAL_LIFETIME, get_node_registration_approval_expiration_time,
        },
    };
    use ic_protobuf::registry::node_operator::v1::NodeOperatorRecord;
    use ic_registry_keys::make_node_operator_record_key;
    use ic_registry_transport::insert;
    use prost::Message;

    fn registry_with_node_operator(node_operator_id: PrincipalId) -> Registry {
        let mut registry = invariant_compliant_registry(0);
        registry.maybe_apply_mutation_internal(vec![insert(
            make_node_operator_record_key(node_operator_id),
            NodeOperatorRecord::default().encode_to_vec(),
        )]);
        registry
    }

    #[test]
    fn test_node_operator_can_approve_node() {
        // Step 1: Prepare the world.
        let node_operator_id = PrincipalId::new_user_test_id(1);
        let node_id = NodeId::from(PrincipalId::new_node_test_id(42));
        let registry = registry_with_node_operator(node_operator_id);
        let now = now_system_time();

        // Step 2: Run the code under test.
        let result = registry.do_approve_add_node_(
            ApproveAddNodePayload {
                node_id: Some(node_id.get()),
            },
            /* caller = */ node_operator_id,
            now,
        );

        // Step 3: Verify results.
        assert_eq!(result, Ok(()));
        assert_eq!(
            get_node_registration_approval_expiration_time(node_operator_id, node_id),
            Some(now + APPROVAL_LIFETIME),
        );
    }

    #[test]
    fn test_only_node_operators_can_approve_nodes() {
        // Step 1: Prepare the world.
        let node_operator_id = PrincipalId::new_user_test_id(1);
        let stranger_id = PrincipalId::new_user_test_id(2);
        let node_id = NodeId::from(PrincipalId::new_node_test_id(42));
        let registry = registry_with_node_operator(node_operator_id);

        // Step 2: Run the code under test.
        let result = registry.do_approve_add_node_(
            ApproveAddNodePayload {
                node_id: Some(node_id.get()),
            },
            /* caller = */ stranger_id,
            now_system_time(),
        );

        // Step 3: Verify results.
        let error = result.unwrap_err();
        assert!(error.contains("not found"), "{error}");
        assert!(error.contains(&stranger_id.to_string()), "{error}");
        assert_eq!(
            get_node_registration_approval_expiration_time(stranger_id, node_id),
            None,
        );
    }

    #[test]
    fn test_approval_requires_node_id() {
        // Step 1: Prepare the world.
        let node_operator_id = PrincipalId::new_user_test_id(1);
        let registry = registry_with_node_operator(node_operator_id);

        // Step 2: Run the code under test.
        let result = registry.do_approve_add_node_(
            ApproveAddNodePayload { node_id: None },
            /* caller = */ node_operator_id,
            now_system_time(),
        );

        // Step 3: Verify results.
        let error = result.unwrap_err();
        assert!(error.contains("node_id"), "{error}");
    }
}
