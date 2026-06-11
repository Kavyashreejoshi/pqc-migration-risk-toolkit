"""
PQC Migration Risk Toolkit - Visualization Dashboard
Part of the Post-Quantum Cryptography Migration Risk Toolkit
"""

import plotly.graph_objects as go
from plotly.subplots import make_subplots
import numpy as np
from collections import defaultdict
import json
import os

# PQC Migration Risk Toolkit
# Google Colab Compatible Version
# pip installs and imports

!pip install -q streamlit pycryptodome cryptography pqcrypto wandb
!pip install -q fastapi uvicorn nest-asyncio pyngrok
!pip install -q numpy pandas matplotlib seaborn plotly

import os
import re
import ast
import json
import time
import hashlib
import warnings
import subprocess
from pathlib import Path
from datetime import datetime
from typing import Dict, List, Tuple, Optional
from dataclasses import dataclass, asdict
from collections import defaultdict

import numpy as np
import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import plotly.graph_objects as go
import plotly.express as px
from plotly.subplots import make_subplots

# Cryptography imports
from Crypto.PublicKey import RSA, ECC
from Crypto.Cipher import PKCS1_OAEP, AES
from Crypto.Signature import pkcs1_15, DSS
from Crypto.Hash import SHA256, SHA384, SHA512
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import rsa, ec, padding
from cryptography.hazmat.backends import default_backend

import warnings
warnings.filterwarnings('ignore')

# Configure plotting style
plt.style.use('seaborn-v0_8-darkgrid')
sns.set_palette("husl")

print("✅ All dependencies loaded successfully!")

# ============================================================================
# PART 2: Cryptographic Vulnerability Scanner
# ============================================================================

@dataclass
class CryptoVulnerability:
    """Detected cryptographic vulnerability"""
    file_path: str
    line_number: int
    code_snippet: str
    vulnerability_type: str  # 'RSA', 'ECC', 'SHA1', 'AES-ECB', etc.
    severity: str  # 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW'
    risk_score: float  # 0-100
    quantum_vulnerable: bool
    recommendation: str
    pqc_replacement: Optional[str]
    migration_difficulty: str  # 'EASY', 'MODERATE', 'HARD'
    harvest_now_decrypt_later_risk: str

class CryptoAuditor:
    """AST-based cryptographic vulnerability scanner"""

    def __init__(self):
        self.vulnerabilities = []
        self.deprecated_patterns = {
            'RSA': [
                r'RSA\.(import_key|generate|construct)',
                r'rsa\.(generate_private_key|RSAPublicKey|RSAPrivateKey)',
                r'PKCS1_OAEP',
                r'PKCS1_v1_5',
                r'RSA\.(encrypt|decrypt|sign|verify)'
            ],
            'ECC': [
                r'ECC\.(import_key|generate)',
                r'ec\.(generate_private_key|EllipticCurve)',
                r'ECDSA',
                r'ECDH',
                r'ecdsa\.(SigningKey|VerifyingKey)'
            ],
            'SHA1': [
                r'SHA1',
                r'hashlib\.sha1',
                r'hashes\.SHA1'
            ],
            'AES-ECB': [
                r'AES\.new\([^,]*,\s*AES\.MODE_ECB',
                r'Cipher\.algorithms\.AES.*MODE_ECB'
            ],
            'DES': [
                r'DES\.(new|import_key)',
                r'DES3\.(new|import_key)'
            ]
        }

        # Mapping to PQC replacements
        self.pqc_mapping = {
            'RSA': {
                'replacement': 'CRYSTALS-Kyber-768 (KEM)',
                'migration': 'MODERATE',
                'note': 'Replace RSA key exchange with Kyber-768 KEM'
            },
            'ECC': {
                'replacement': 'CRYSTALS-Dilithium-3 (Signatures) or Kyber-768 (KEM)',
                'migration': 'MODERATE',
                'note': 'Replace ECC with appropriate PQC primitive'
            },
            'SHA1': {
                'replacement': 'SHA-384 or SHA-512 (for hash-based PQC)',
                'migration': 'EASY',
                'note': 'Upgrade to collision-resistant hash functions'
            },
            'AES-ECB': {
                'replacement': 'AES-GCM or AES-CBC with proper IV',
                'migration': 'EASY',
                'note': 'Replace insecure cipher mode'
            },
            'DES': {
                'replacement': 'AES-256-GCM',
                'migration': 'EASY',
                'note': 'Replace obsolete cipher'
            }
        }

        # Risk scoring matrix
        self.risk_matrix = {
            'RSA': {'base_score': 85, 'quantum_vulnerable': True,
                    'hndl_risk': 'HIGH - All RSA-encrypted data will be decryptable by quantum computers'},
            'ECC': {'base_score': 80, 'quantum_vulnerable': True,
                    'hndl_risk': 'HIGH - ECC is completely broken by Shor\'s algorithm'},
            'SHA1': {'base_score': 60, 'quantum_vulnerable': False,
                     'hndl_risk': 'MEDIUM - Collision attacks already feasible'},
            'AES-ECB': {'base_score': 70, 'quantum_vulnerable': False,
                       'hndl_risk': 'LOW - Not directly quantum vulnerable but insecure mode'},
            'DES': {'base_score': 75, 'quantum_vulnerable': False,
                   'hndl_risk': 'MEDIUM - Brute-force attacks feasible with moderate resources'}
        }

    def audit_file(self, file_path: str):
        """Audit a single Python file for crypto vulnerabilities"""
        try:
            with open(file_path, 'r', encoding='utf-8') as f:
                content = f.read()
                lines = content.split('\n')
        except Exception as e:
            print(f"❌ Error reading {file_path}: {e}")
            return

        for vuln_type, patterns in self.deprecated_patterns.items():
            for pattern in patterns:
                for i, line in enumerate(lines, 1):
                    if re.search(pattern, line, re.IGNORECASE):
                        risk_info = self.risk_matrix.get(vuln_type, {
                            'base_score': 50,
                            'quantum_vulnerable': False,
                            'hndl_risk': 'UNKNOWN'
                        })

                        vulnerability = CryptoVulnerability(
                            file_path=file_path,
                            line_number=i,
                            code_snippet=line.strip()[:100],
                            vulnerability_type=vuln_type,
                            severity=self._calculate_severity(risk_info['base_score']),
                            risk_score=risk_info['base_score'],
                            quantum_vulnerable=risk_info['quantum_vulnerable'],
                            recommendation=self.pqc_mapping.get(vuln_type, {}).get('note', 'Review and update'),
                            pqc_replacement=self.pqc_mapping.get(vuln_type, {}).get('replacement'),
                            migration_difficulty=self.pqc_mapping.get(vuln_type, {}).get('migration', 'MODERATE'),
                            harvest_now_decrypt_later_risk=risk_info['hndl_risk']
                        )
                        self.vulnerabilities.append(vulnerability)

    def audit_directory(self, directory_path: str):
        """Recursively audit all Python files in directory"""
        print(f"🔍 Auditing directory: {directory_path}")
        py_files = list(Path(directory_path).rglob('*.py'))
        print(f"📁 Found {len(py_files)} Python files")

        for py_file in py_files:
            self.audit_file(str(py_file))

        print(f"✅ Audit complete! Found {len(self.vulnerabilities)} vulnerabilities")
        return self.vulnerabilities

    def _calculate_severity(self, risk_score: float) -> str:
        """Map risk score to severity level"""
        if risk_score >= 80:
            return 'CRITICAL'
        elif risk_score >= 60:
            return 'HIGH'
        elif risk_score >= 40:
            return 'MEDIUM'
        else:
            return 'LOW'

    def generate_report(self) -> Dict:
        """Generate structured JSON migration risk report"""
        report = {
            'audit_metadata': {
                'timestamp': datetime.now().isoformat(),
                'total_files_scanned': len(set(v.file_path for v in self.vulnerabilities)),
                'total_vulnerabilities': len(self.vulnerabilities),
                'pqc_standard': 'NIST SP 800-208 (Initial Public Draft)',
                'threat_model': 'Harvest Now, Decrypt Later (HNDL)'
            },
            'summary': self._generate_summary(),
            'vulnerabilities': [asdict(v) for v in self.vulnerabilities],
            'migration_plan': self._generate_migration_plan(),
            'risk_heatmap': self._generate_risk_heatmap()
        }
        return report

    def _generate_summary(self) -> Dict:
        """Generate vulnerability summary statistics"""
        summary = defaultdict(int)
        for v in self.vulnerabilities:
            summary[v.vulnerability_type] += 1
            summary[f"severity_{v.severity}"] += 1
            summary['quantum_vulnerable' if v.quantum_vulnerable else 'classical'] += 1

        return dict(summary)

    def _generate_migration_plan(self) -> List[Dict]:
        """Generate prioritized migration plan"""
        plan = []
        for v in self.vulnerabilities:
            plan.append({
                'priority': v.severity,
                'file': v.file_path,
                'line': v.line_number,
                'current': v.vulnerability_type,
                'replacement': v.pqc_replacement,
                'difficulty': v.migration_difficulty
            })

        # Sort by severity priority
        severity_order = {'CRITICAL': 0, 'HIGH': 1, 'MEDIUM': 2, 'LOW': 3}
        plan.sort(key=lambda x: severity_order.get(x['priority'], 99))

        return plan

    def _generate_risk_heatmap(self) -> Dict:
        """Generate risk distribution heatmap data"""
        files = defaultdict(lambda: {'CRITICAL': 0, 'HIGH': 0, 'MEDIUM': 0, 'LOW': 0})
        for v in self.vulnerabilities:
            files[v.file_path][v.severity] += 1

        return dict(files)
# ============================================================================
# PART 3: Test Code Generation (Sample Vulnerable Codebase)
# ============================================================================

# Create a sample vulnerable codebase for testing
!mkdir -p /content/test_codebase/crypto_module
!mkdir -p /content/test_codebase/payments
!mkdir -p /content/test_codebase/auth

# Sample 1: Legacy RSA implementation
with open('/content/test_codebase/crypto_module/legacy_rsa.py', 'w') as f:
    f.write('''
"""Legacy RSA implementation with multiple vulnerabilities"""
from Crypto.PublicKey import RSA
from Crypto.Cipher import PKCS1_OAEP
from Crypto.Hash import SHA256
import hashlib

class LegacyEncryption:
    def __init__(self):
        # VULNERABILITY: RSA-1024 key generation
        self.key = RSA.generate(1024)

    def encrypt_data(self, data: bytes) -> bytes:
        # VULNERABILITY: PKCS1_OAEP with RSA
        cipher = PKCS1_OAEP.new(self.key)
        return cipher.encrypt(data)

    def legacy_hash(self, data: bytes) -> str:
        # VULNERABILITY: SHA1 usage
        return hashlib.sha1(data).hexdigest()

    def sign_document(self, document: bytes) -> bytes:
        # VULNERABILITY: RSA signature
        hash_obj = SHA256.new(document)
        from Crypto.Signature import pkcs1_15
        signature = pkcs1_15.new(self.key).sign(hash_obj)
        return signature

class KeyExchange:
    def __init__(self):
        # VULNERABILITY: RSA key exchange
        self.server_key = RSA.generate(2048)

    def exchange_keys(self, client_public_key):
        # VULNERABILITY: RSA-based key encapsulation
        cipher = PKCS1_OAEP.new(self.server_key)
        session_key = b"secure_session_key_123"
        return cipher.encrypt(session_key)
''')

# Sample 2: ECC vulnerabilities
with open('/content/test_codebase/crypto_module/ecc_crypto.py', 'w') as f:
    f.write('''
"""ECC-based cryptography with vulnerabilities"""
from Crypto.PublicKey import ECC
from Crypto.Signature import DSS
from Crypto.Hash import SHA256

class ECCSigner:
    def __init__(self):
        # VULNERABILITY: ECC key generation
        self.key = ECC.generate(curve='P-256')

    def sign_message(self, message: bytes) -> bytes:
        # VULNERABILITY: ECDSA signing
        h = SHA256.new(message)
        signer = DSS.new(self.key, 'fips-186-3')
        return signer.sign(h)

    def verify_signature(self, message: bytes, signature: bytes) -> bool:
        # VULNERABILITY: ECDSA verification
        h = SHA256.new(message)
        verifier = DSS.new(self.key, 'fips-186-3')
        try:
            verifier.verify(h, signature)
            return True
        except:
            return False

class ECDHExchange:
    def __init__(self):
        # VULNERABILITY: ECDH key exchange
        self.private_key = ECC.generate(curve='P-384')

    def derive_shared_secret(self, peer_public_key):
        # VULNERABILITY: ECC-based key exchange
        shared_secret = self.private_key.d * peer_public_key.pointQ
        return shared_secret
''')

# Sample 3: Weak cryptographic practices
with open('/content/test_codebase/payments/payment_crypto.py', 'w') as f:
    f.write('''
"""Payment processing with cryptographic vulnerabilities"""
from Crypto.Cipher import AES
from Crypto.Util.Padding import pad
from Crypto.PublicKey import RSA
import hashlib

class PaymentProcessor:
    def __init__(self):
        # VULNERABILITY: AES-ECB mode
        self.aes_key = b"weak_key_123456"  # Weak key
        # VULNERABILITY: RSA-2048
        self.rsa_key = RSA.generate(2048)

    def encrypt_card(self, card_number: str) -> bytes:
        # VULNERABILITY: AES-ECB for sensitive data
        cipher = AES.new(self.aes_key, AES.MODE_ECB)
        padded_data = pad(card_number.encode(), AES.block_size)
        return cipher.encrypt(padded_data)

    def generate_receipt_hash(self, transaction_data: str) -> str:
        # VULNERABILITY: SHA1 for integrity
        return hashlib.sha1(transaction_data.encode()).hexdigest()

    def encrypt_session_key(self) -> bytes:
        # VULNERABILITY: RSA encryption
        from Crypto.Cipher import PKCS1_OAEP
        cipher = PKCS1_OAEP.new(self.rsa_key)
        session_key = b"session_key_456"
        return cipher.encrypt(session_key)
''')

# Sample 4: Authentication module
with open('/content/test_codebase/auth/authentication.py', 'w') as f:
    f.write('''
"""Authentication module with deprecated cryptography"""
from Crypto.PublicKey import RSA, ECC
from Crypto.Signature import pkcs1_15, DSS
from Crypto.Hash import SHA1, SHA256
import hashlib

class AuthManager:
    def __init__(self):
        # VULNERABILITY: Multiple crypto issues
        self.rsa_signing_key = RSA.generate(2048)
        self.ecc_key = ECC.generate(curve='P-256')

    def sign_auth_token(self, user_id: str) -> bytes:
        # VULNERABILITY: RSA PKCS1v1.5 signature
        h = SHA1.new(user_id.encode())  # Also SHA1 vulnerability
        return pkcs1_15.new(self.rsa_signing_key).sign(h)

    def verify_token(self, token: bytes, user_id: str) -> bool:
        # VULNERABILITY: ECC verification
        h = SHA256.new(user_id.encode())
        verifier = DSS.new(self.ecc_key, 'fips-186-3')
        try:
            verifier.verify(h, token)
            return True
        except:
            return False

    def hash_password(self, password: str) -> str:
        # VULNERABILITY: SHA1 password hashing
        return hashlib.sha1(password.encode()).hexdigest()

    def create_digital_signature(self, document: bytes) -> tuple:
        # VULNERABILITY: Multiple signature schemes
        rsa_sig = pkcs1_15.new(self.rsa_signing_key).sign(SHA256.new(document))
        ecc_sig = DSS.new(self.ecc_key, 'fips-186-3').sign(SHA256.new(document))
        return rsa_sig, ecc_sig
''')

print("✅ Test codebase created with intentional vulnerabilities!")

# ============================================================================
# PART 4: Run the Audit and Generate Report
# ============================================================================

# Initialize auditor
auditor = CryptoAuditor()

# Run audit on test codebase
vulnerabilities = auditor.audit_directory('/content/test_codebase')

# Generate report
report = auditor.generate_report()

# Display summary
print("\n" + "="*80)
print("🔐 PQC MIGRATION RISK REPORT")
print("="*80)
print(f"\n📊 Audit Summary:")
print(f"   Total files scanned: {report['audit_metadata']['total_files_scanned']}")
print(f"   Total vulnerabilities: {report['audit_metadata']['total_vulnerabilities']}")
print(f"   Quantum-vulnerable instances: {report['summary'].get('quantum_vulnerable', 0)}")
print(f"   Harvest Now, Decrypt Later risk: ACTIVE")

print(f"\n🔴 Vulnerability Breakdown:")
for vuln_type, count in report['summary'].items():
    if not vuln_type.startswith('severity_') and vuln_type not in ['quantum_vulnerable', 'classical']:
        print(f"   {vuln_type}: {count} instances")

print(f"\n⚠️  Severity Distribution:")
severity_counts = {k.replace('severity_', ''): v for k, v in report['summary'].items()
                   if k.startswith('severity_')}
for severity, count in severity_counts.items():
    print(f"   {severity}: {count}")

# Save report to JSON
with open('/content/pqc_migration_report.json', 'w') as f:
    json.dump(report, f, indent=2, default=str)

print(f"\n✅ Report saved to: /content/pqc_migration_report.json")

🔍 Auditing directory: /content/test_codebase
📁 Found 4 Python files
✅ Audit complete! Found 29 vulnerabilities

================================================================================
🔐 PQC MIGRATION RISK REPORT
================================================================================

📊 Audit Summary:
   Total files scanned: 4
   Total vulnerabilities: 29
   Quantum-vulnerable instances: 17
   Harvest Now, Decrypt Later risk: ACTIVE

🔴 Vulnerability Breakdown:
   RSA: 10 instances
   ECC: 7 instances
   SHA1: 11 instances
   AES-ECB: 1 instances

⚠️  Severity Distribution:
   CRITICAL: 17
   HIGH: 12

✅ Report saved to: /content/pqc_migration_report.json

# ============================================================================
# PART 5: Visualization Dashboard
# ============================================================================

def create_visualization_dashboard(report):
    """Create comprehensive visualization dashboard"""

    # Create subplot figure
    fig = make_subplots(
        rows=3, cols=2,
        subplot_titles=('Vulnerability Distribution',
                       'Severity Breakdown',
                       'PQC Algorithm Key Sizes Comparison',
                       'PQC Performance Benchmarks',
                       'Migration Difficulty Distribution',
                       'Quantum Risk Matrix'),
        specs=[[{'type': 'pie'}, {'type': 'bar'}],
               [{'type': 'bar'}, {'type': 'bar'}],
               [{'type': 'bar'}, {'type': 'heatmap'}]],
        vertical_spacing=0.12,
        horizontal_spacing=0.1
    )

    # 1. Vulnerability Distribution (Pie Chart)
    vuln_types = [k for k, v in report['summary'].items()
                  if not k.startswith('severity_') and k not in ['quantum_vulnerable', 'classical']]
    vuln_counts = [report['summary'][k] for k in vuln_types]

    fig.add_trace(
        go.Pie(labels=vuln_types, values=vuln_counts,
               hole=0.3, textinfo='label+percent'),
        row=1, col=1
    )

    # 2. Severity Breakdown (Bar Chart)
    severities = ['CRITICAL', 'HIGH', 'MEDIUM', 'LOW']
    sev_counts = [report['summary'].get(f'severity_{s}', 0) for s in severities]
    colors = ['#FF0000', '#FFA500', '#FFD700', '#90EE90']

    fig.add_trace(
        go.Bar(x=severities, y=sev_counts, marker_color=colors,
               text=sev_counts, textposition='auto'),
        row=1, col=2
    )

    # 3. PQC Key Sizes Comparison
    try:
        algo_names = []
        key_sizes = []
        for algo, info in PQC_ALGORITHMS.items():
            algo_names.append(algo)
            key_sizes.append(info.public_key_size / 1024)  # Convert to KB

        fig.add_trace(
            go.Bar(x=algo_names, y=key_sizes,
                   marker_color=['#1f77b4', '#ff7f0e', '#2ca02c', '#d62728'],
                   text=[f'{s:.1f} KB' for s in key_sizes], textposition='auto'),
            row=2, col=1
        )
    except NameError:
        print("Warning: PQC_ALGORITHMS is not defined. Skipping PQC Algorithm Key Sizes Comparison.")


    # 4. PQC Performance Benchmarks
    try:
        perf_data = []
        for algo_name, metrics in benchmark_results.items():
            if PQC_ALGORITHMS[algo_name].type == 'KEM':
                perf_data.append(go.Bar(
                    name=f'{algo_name} (KEM)',
                    x=['KeyGen', 'Encaps', 'Decaps'],
                    y=[metrics['keygen_mean'], metrics['encaps_mean'], metrics['decaps_mean']],
                    text=[f'{v:.0f} μs' for v in [metrics['keygen_mean'],
                                                  metrics['encaps_mean'],
                                                  metrics['decaps_mean']]],
                    textposition='auto'
                ))
            else:
                perf_data.append(go.Bar(
                    name=f'{algo_name} (Sig)',
                    x=['KeyGen', 'Sign', 'Verify'],
                    y=[metrics['keygen_mean'], metrics['sign_mean'], metrics['verify_mean']],
                    text=[f'{v:.0f} μs' for v in [metrics['keygen_mean'],
                                                  metrics['sign_mean'],
                                                  metrics['verify_mean']]],
                    textposition='auto'
                ))

        for trace in perf_data:
            fig.add_trace(trace, row=2, col=2)
    except NameError:
        print("Warning: benchmark_results or PQC_ALGORITHMS not defined. Skipping PQC Performance Benchmarks.")

    # 5. Migration Difficulty Distribution
    difficulties = defaultdict(int)
    for v in report['vulnerabilities']:
        difficulties[v['migration_difficulty']] += 1

    diff_order = ['EASY', 'MODERATE', 'HARD']
    diff_counts = [difficulties[d] for d in diff_order]

    fig.add_trace(
        go.Bar(x=diff_order, y=diff_counts,
               marker_color=['#90EE90', '#FFD700', '#FF6347'],
               text=diff_counts, textposition='auto'),
        row=3, col=1
    )

    # 6. Quantum Risk Matrix
    risk_matrix = np.zeros((len(vuln_types), 3))
    for i, vuln_type in enumerate(vuln_types):
        risk_info = auditor.risk_matrix.get(vuln_type, {})
        risk_matrix[i, 0] = risk_info.get('base_score', 0)
        risk_matrix[i, 1] = 1 if risk_info.get('quantum_vulnerable', False) else 0
        risk_matrix[i, 2] = {'HIGH': 2, 'MEDIUM': 1, 'LOW': 0}.get(
            risk_info.get('hndl_risk', 'UNKNOWN').split(' -')[0], 0)

    fig.add_trace(
        go.Heatmap(
            z=risk_matrix.T,
            x=vuln_types,
            y=['Risk Score', 'Quantum Vuln.', 'HNDL Risk'],
            colorscale='RdYlGn_r',
            showscale=True
        ),
        row=3, col=2
    )

    # Update layout
    fig.update_layout(
        height=1200,
        showlegend=True,
        title_text="🔐 Post-Quantum Cryptography Migration Risk Dashboard",
        title_font_size=20,
        title_x=0.5
    )

    # Update axes
    fig.update_xaxes(title_text="Vulnerability Type", row=1, col=2)
    fig.update_xaxes(title_text="Algorithm", row=2, col=1)
    fig.update_xaxes(title_text="Operation", row=2, col=2)
    fig.update_xaxes(title_text="Difficulty", row=3, col=1)

    fig.update_yaxes(title_text="Count", row=1, col=2)
    fig.update_yaxes(title_text="Size (KB)", row=2, col=1)
    fig.update_yaxes(title_text="Time (μs)", row=2, col=2)
    fig.update_yaxes(title_text="Count", row=3, col=1)

    return fig

# Create and display dashboard
dashboard = create_visualization_dashboard(report)
dashboard.show()

# Save dashboard as HTML
dashboard.write_html('/content/pqc_dashboard.html')
print("✅ Dashboard saved to: /content/pqc_dashboard.html")



# ============================================================================
# PART 6: Migration Risk Scoring and Recommendations Engine
# ============================================================================

class MigrationRiskScorer:
    """Calculate comprehensive migration risk scores"""

    def __init__(self, vulnerabilities):
        self.vulnerabilities = vulnerabilities
        self.risk_scores = {}

    def calculate_file_risk_scores(self):
        """Calculate per-file risk scores"""
        file_scores = defaultdict(lambda: {
            'total_vulns': 0,
            'critical_vulns': 0,
            'quantum_vulns': 0,
            'risk_score': 0,
            'max_severity': 'LOW'
        })

        severity_weights = {
            'CRITICAL': 100,
            'HIGH': 75,
            'MEDIUM': 50,
            'LOW': 25
        }

        for vuln in self.vulnerabilities:
            file_path = vuln.file_path
            file_data = file_scores[file_path]

            file_data['total_vulns'] += 1

            # Keep track of the maximum individual vulnerability risk score
            file_data['risk_score'] = max(file_data['risk_score'], vuln.risk_score)

            if vuln.severity == 'CRITICAL':
                file_data['critical_vulns'] += 1
            if vuln.quantum_vulnerable:
                file_data['quantum_vulns'] += 1

            # Update max_severity based on severity_weights
            current_max_severity_weight = severity_weights.get(file_data['max_severity'], 0)
            vuln_severity_weight = severity_weights.get(vuln.severity, 0)
            if vuln_severity_weight > current_max_severity_weight:
                file_data['max_severity'] = vuln.severity

        # After iterating through all vulnerabilities, finalize file risk scores
        for file_path, data in file_scores.items():
            # Apply additional weighting/bonuses based on critical and quantum vulns
            # Ensure the score does not exceed 100
            if data['critical_vulns'] > 0:
                data['risk_score'] = min(100, data['risk_score'] + (data['critical_vulns'] * 5)) # Each critical adds 5 bonus points
            if data['quantum_vulns'] > 0:
                data['risk_score'] = min(100, data['risk_score'] + 10) # Flat bonus for any quantum vulnerability presence

        self.risk_scores = dict(file_scores)
        return self.risk_scores




