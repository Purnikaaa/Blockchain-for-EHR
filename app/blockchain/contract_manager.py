import json
import os
from web3 import Web3
from eth_account import Account
import hashlib

class ContractManager:
    """Manages blockchain contract interactions and automatic address loading"""
    
    def __init__(self, ganache_url="http://127.0.0.1:8545"):
        self.ganache_url = ganache_url
        self.w3 = Web3(Web3.HTTPProvider(ganache_url))
        self.contract = None
        self.contract_address = None
        self.contract_abi = None
        self.admin_account = None
        
        # Load contract info automatically
        self._load_contract_info()
        self._setup_admin_account()
    
    def _load_contract_info(self):
        """Automatically load the latest deployed contract address and ABI"""
        contract_info_path = os.path.join(os.path.dirname(__file__), 'contract_info.json')
        
        if os.path.exists(contract_info_path):
            try:
                with open(contract_info_path, 'r') as f:
                    contract_info = json.load(f)
                
                self.contract_address = contract_info['address']
                self.contract_abi = contract_info['abi']
                
                # Initialize contract instance
                if self.w3.is_connected():
                    self.contract = self.w3.eth.contract(
                        address=self.contract_address,
                        abi=self.contract_abi
                    )
                    print(f"Contract loaded at: {self.contract_address}")
                else:
                    print("Warning: Cannot connect to Ganache")
                    
            except Exception as e:
                print(f"Error loading contract info: {e}")
        else:
            print(f"Contract info file not found at: {contract_info_path}")
    
    def _setup_admin_account(self):
        """Setup admin account for contract interactions"""
        # Use default Ganache account
        admin_private_key = "0x55ceb4a0237a312c0c6eff92c1fe2d3851de7754a03a88d9ecbd113ee663a19c"
        self.admin_account = Account.from_key(admin_private_key)
    
    def _create_patient_id(self, patient_db_id, email):
        """Create a unique blockchain patient ID from database ID and email"""
        combined = f"{patient_db_id}:{email}"
        return "0x" + hashlib.sha256(combined.encode()).hexdigest()
    
    def _send_transaction(self, function_call, from_account=None):
        """Send a transaction to the blockchain"""
        if not self.contract or not self.w3.is_connected():
            raise Exception("Contract not available or not connected to blockchain")
        
        account = from_account or self.admin_account
        chain_id = self.w3.eth.chain_id
        # Estimate gas and fees
        try:
            estimated_gas = function_call.estimate_gas({'from': account.address})
        except Exception:
            estimated_gas = 300000
        gas_price = None
        max_fee_per_gas = None
        max_priority_fee_per_gas = None
        try:
            # Prefer EIP-1559 if available
            base_gas_price = self.w3.eth.gas_price
            max_fee_per_gas = base_gas_price
            max_priority_fee_per_gas = base_gas_price // 10 or 1
        except Exception:
            gas_price = self.w3.to_wei('2', 'gwei')

        nonce = self.w3.eth.get_transaction_count(account.address, 'pending')
        tx_params = {
            'from': account.address,
            'gas': int(estimated_gas * 1.2),
            'nonce': nonce,
            'chainId': chain_id,
            'value': 0
        }
        if gas_price is not None:
            tx_params['gasPrice'] = gas_price
        else:
            tx_params['maxFeePerGas'] = max_fee_per_gas
            tx_params['maxPriorityFeePerGas'] = max_priority_fee_per_gas

        # Build transaction
        transaction = function_call.build_transaction(tx_params)
        
        # Sign transaction
        signed_txn = self.w3.eth.account.sign_transaction(transaction, account.key)
        
        # Send transaction
        tx_hash = self.w3.eth.send_raw_transaction(signed_txn.rawTransaction)
        
        # Wait for transaction receipt
        receipt = self.w3.eth.wait_for_transaction_receipt(tx_hash)
        
        return receipt
    
    def register_patient_on_blockchain(self, patient_db_id, email, patient_address=None):
        """Register a patient on the blockchain"""
        try:
            patient_id = self._create_patient_id(patient_db_id, email)
            address = patient_address or self.admin_account.address
            
            function_call = self.contract.functions.registerPatient(
                Web3.to_bytes(hexstr=patient_id),
                address
            )
            
            receipt = self._send_transaction(function_call)
            
            if receipt.status == 1:
                return patient_id
            else:
                raise Exception("Transaction failed")
                
        except Exception as e:
            print(f"Error registering patient on blockchain: {e}")
            return None
    
    def add_medical_record(self, patient_blockchain_id, encrypted_data, doctor_address=None):
        """Add a medical record to the blockchain"""
        try:
            from_account = self.admin_account
            if doctor_address:
                # In a real system, you'd have doctor private keys
                # For demo, using admin account
                pass
            
            function_call = self.contract.functions.addMedicalRecord(
                Web3.to_bytes(hexstr=patient_blockchain_id),
                encrypted_data
            )
            
            receipt = self._send_transaction(function_call, from_account)
            
            if receipt.status == 1:
                # Extract record ID from logs
                record_added_event = self.contract.events.MedicalRecordAdded().process_receipt(receipt)
                if record_added_event:
                    return record_added_event[0]['args']['recordId']
            
            return None
            
        except Exception as e:
            print(f"Error adding medical record: {e}")
            return None
    
    def get_patient_records(self, patient_blockchain_id):
        """Get all medical record IDs for a patient"""
        try:
            patient_id_bytes = Web3.to_bytes(hexstr=patient_blockchain_id)
            record_ids = self.contract.functions.getPatientRecords(patient_id_bytes).call()
            return record_ids
        except Exception as e:
            print(f"Error getting patient records: {e}")
            return []
    
    def get_medical_record(self, record_id):
        """Get a specific medical record"""
        try:
            record = self.contract.functions.getMedicalRecord(record_id).call()
            return {
                'id': record[0],
                'patient_id': record[1].hex(),
                'doctor_address': record[2],
                'encrypted_data': record[3],
                'timestamp': record[4],
                'is_active': record[5]
            }
        except Exception as e:
            print(f"Error getting medical record: {e}")
            return None
    
    def authorize_doctor(self, doctor_address):
        """Authorize a doctor to add medical records"""
        try:
            function_call = self.contract.functions.authorizeDoctor(doctor_address)
            receipt = self._send_transaction(function_call)
            return receipt.status == 1
        except Exception as e:
            print(f"Error authorizing doctor: {e}")
            return False
    
    def is_patient_registered(self, patient_blockchain_id):
        """Check if a patient is registered on blockchain"""
        try:
            patient_id_bytes = Web3.to_bytes(hexstr=patient_blockchain_id)
            return self.contract.functions.isPatientRegistered(patient_id_bytes).call()
        except Exception as e:
            print(f"Error checking patient registration: {e}")
            return False
    
    def encrypt_medical_data(self, data):
        """Simple encryption for medical data (in production, use proper encryption)"""
        import base64
        
        # This is a simple example - in production, use proper encryption
        # like AES encryption with patient-specific keys
        encoded_data = base64.b64encode(json.dumps(data).encode()).decode()
        return f"ENC:{encoded_data}"
    
    def decrypt_medical_data(self, encrypted_data):
        """Simple decryption for medical data"""
        import base64
        
        try:
            if encrypted_data.startswith("ENC:"):
                encoded_data = encrypted_data[4:]
                decoded_data = base64.b64decode(encoded_data).decode()
                return json.loads(decoded_data)
            return encrypted_data
        except Exception as e:
            print(f"Error decrypting data: {e}")
            return encrypted_data

