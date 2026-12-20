"""
Policy engine for OpsPilot that evaluates policies against Kubernetes resources.
"""

import yaml
from pathlib import Path
from typing import Dict, List, Any, Tuple
from datetime import datetime


class PolicyEvaluationError(Exception):
    """Custom exception for policy evaluation errors."""
    pass


class PolicyEngine:
    """
    Policy engine that evaluates Kubernetes resources against defined policies.
    """
    
    def __init__(self, policy_directory: str = "examples/policies"):
        self.policy_directory = policy_directory
        self.policy_files = list(Path(policy_directory).glob "*.yaml")
        if not self.policy_files:
            raise PolicyEvaluationError(f"No policy files found in {policy_directory}")
    
    def load_policy(self, policy_file: str) -> Dict[str, Any]:
        """Load a single policy file."""
        with open(policy_file, 'r') as f:
            return yaml.safe_load(f)
    
    def evaluate_policy(self, policy: Dict[str, Any], resource: Dict[str, Any]) -> Tuple[bool, str]:
        """
        Evaluate a single policy against a Kubernetes resource.
        
        Args:
            policy: Policy definition as loaded from YAML
            resource: Kubernetes resource to evaluate
        
        Returns:
            Tuple of (policy_met, policy_reason)
        """
        # Check namespace restrictions
        if 'namespace' in policy.get('restrictions', {}):
            allowed_namespaces = policy['restrictions']['namespace'].get('allowed', [])
            denied_namespaces = policy['restrictions']['namespace'].get('denied', [])
            
            resource_namespace = resource.get('metadata', {}).get('namespace', 'default')
            
            if resource_namespace in denied_namespaces:
                return False, f"Namespace {resource_namespace} is not allowed by policy"
            
            if allowed_namespaces and resource_namespace not in allowed_namespaces:
                return False, f"Namespace {resource_namespace} is not allowed by policy"
        
        # Check blast radius limits
        if 'blast_radius' in policy.get('limits', {}):
            max_resources = policy['limits']['blast_radius'].get('max_resources', float('inf'))
            current_resource_count = len(self.get_all_resources())
            
            if current_resource_count >= max_resources:
                return False, f"Blast radius limit exceeded: {current_resource_count} resources"
        
        # Check production approval requirement
        if 'production_approval' in policy.get('requirements', {}):
            production_approval_required = policy['requirements']['production_approval'].get('enabled', False)
            
            if production_approval_required and not resource.get('metadata', {}).get('annotations', {}).get('approved'):
                return False, "Production approval required but not provided"
        
        return True, "Policy satisfied"
    
    def evaluate_resource(self, resource: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        Evaluate a Kubernetes resource against all policies.
        
        Args:
            resource: Kubernetes resource to evaluate
        
        Returns:
            List of evaluation results for each policy
        """
        results = []
        
        for policy_file in self.policy_files:
            try:
                policy = self.load_policy(policy_file)
                policy_met, reason = self.evaluate_policy(policy, resource)
                results.append({
                    'policy_name': policy.get('name', 'unnamed_policy'),
                    'policy_file': policy_file.name,
                    'policy_met': policy_met,
                    'reason': reason,
                    'evaluated_at': datetime.now().isoformat()
                })
            except Exception as e:
                results.append({
                    'policy_name': Path(policy_file).stem,
                    'policy_file': policy_file.name,
                    'policy_met': False,
                    'reason': f"Policy evaluation error: {str(e)}",
                    'evaluated_at': datetime.now().isoformat()
                })
        
        return results