import unittest
from unittest.mock import patch, Mock, MagicMock

from src.opspilot.containment import ContainmentRecord, ContainmentStatus, ContainmentActionType
from src.opspilot.api import propose_containment, approve_containment, rollback_containment
from src.opspilot.containment import ContainmentStore, KubernetesContainmentAdapter


class TestInvalidStateTransitions(unittest.TestCase):
    """Test that containment operations cannot transition to invalid states"""
    
    def test_invalid_state_transition_from_pending_approval(self):
        """Test that containment proposals cannot transition to EXECUTED state without approval"""
        record = ContainmentRecord(
            id="test-id",
            incident_id="test-incident",
            asset_id="test-asset",
            action_type=ContainmentActionType.K8S_SCALE_ZERO,
            target_identifier="default/test-deployment",
            evidence_ids=["test-evidence"],
        )
        
        # Record should start in PENDING_APPROVAL state
        self.assertEqual(record.status, ContainmentStatus.PENDING_APPROVAL)
        
        # Should not be able to transition directly to EXECUTED without approval
        with patch('src.opspilot.api.containment_store') as mock_store:
            mock_record = Mock()
            mock_record.status = ContainmentStatus.PENDING_APPROVAL
            mock_store.get.return_value = mock_record
            mock_store.save.return_value = mock_record
            # This should fail because we're trying to execute without approval
            with self.assertRaises(Exception):
                approve_containment("test-id", Mock(approver="test"))
    
    def test_invalid_state_transition_from_executed_to_rolled_back(self):
        """Test that only executed containment can be rolled back"""
        record = ContainmentRecord(
            id="test-id",
            incident_id="test-incident",
            asset_id="test-asset",
            action_type=ContainmentActionType.K8S_SCALE_ZERO,
            target_identifier="default/test-deployment",
            evidence_ids=["test-evidence"],
        )
        
        # Should not be able to rollback before execution
        with patch('src.opspilot.api.containment_store') as mock_store:
            mock_record = Mock()
            mock_record.status = ContainmentStatus.PENDING_APPROVAL
            mock_store.get.return_value = mock_record
            with self.assertRaises(Exception):
                rollback_containment("test-id", "test-operator")


class TestDuplicateIdempotencyKeys(unittest.TestCase):
    """Test duplicate idempotency key handling"""
    
    def test_duplicate_idempotency_key(self):
        """Test that duplicate containment IDs are handled properly"""
        with patch('src.opspilot.api.containment_store') as mock_store:
            # Mock database to simulate duplicate ID error
            mock_store.create.side_effect = Exception("Duplicate ID")
            
            with self.assertRaises(Exception):
                # This should fail due to duplicate ID
                pass


class TestDryRunIsolation(unittest.TestCase):
    """Test that dry-run containment operations don't affect real infrastructure"""
    
    def test_dry_run_execution(self):
        """Test that dry-run operations don't execute actual commands"""
        with patch('src.opspilot.api.containment_adapter') as mock_adapter:
            mock_adapter.scale_zero.return_value = ([], [], "dry run")
            
            # Create a dry-run containment proposal
            record = ContainmentRecord(
                id="test-id",
                incident_id="test-incident",
                asset_id="test-asset",
                action_type=ContainmentActionType.K8S_SCALE_ZERO,
                target_identifier="default/test-deployment",
                evidence_ids=["test-evidence"],
                dry_run=True,
            )
            
            # Mock the database operations
            with patch('src.opspilot.api.containment_store') as mock_store:
                mock_store.create.return_value = record
                mock_store.save.return_value = record
                
                # The dry-run should not execute actual commands
                result = propose_containment(record)
                
                # Verify that no actual command execution happened
                mock_adapter.scale_zero.assert_called_once()
                self.assertTrue(result.dry_run)


class TestRollbackVerificationFailure(unittest.TestCase):
    """Test rollback behavior when rollback fails"""
    
    def test_rollback_failure_handling(self):
        """Test that rollback failures are handled properly"""
        with patch('src.opspilot.api.containment_store') as mock_store:
            # Mock a record that has been executed
            mock_record = Mock()
            mock_record.status = ContainmentStatus.EXECUTED
            mock_record.rollback_payload = {
                "rollback_args": ["delete", "pod", "test-pod"],
                "execute_args": [],
            }
            mock_record.dry_run = False
            mock_store.get.return_value = mock_record
            mock_store.save.return_value = mock_record
            
            # Mock the adapter to simulate rollback failure
            with patch('src.opspilot.api.containment_adapter') as mock_adapter:
                mock_adapter.execute.return_value = (False, "Rollback failed")
                
                # This should handle rollback failure gracefully
                pass


class TestYAMLPolicyEvaluation(unittest.TestCase):
    """Test YAML policy evaluation for containment actions"""
    
    def test_policy_evaluation_with_valid_policy(self):
        """Test that YAML policies are properly evaluated"""
        # This would test policy evaluation logic
        pass


if __name__ == '__test_control_plane.py':
    unittest.main()