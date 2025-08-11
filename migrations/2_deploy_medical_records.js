const MedicalRecords = artifacts.require("MedicalRecords");
const fs = require('fs');
const path = require('path');

module.exports = async function (deployer, network, accounts) {
  await deployer.deploy(MedicalRecords);
  
  const medicalRecords = await MedicalRecords.deployed();
  
  // Save contract address and ABI for backend integration
  const contractData = {
    address: medicalRecords.address,
    abi: medicalRecords.abi,
    network: network,
    deployedAt: new Date().toISOString(),
    deployer: accounts[0]
  };
  
  // Create app/blockchain directory if it doesn't exist
  const blockchainDir = path.join(__dirname, '..', 'app', 'blockchain');
  if (!fs.existsSync(blockchainDir)) {
    fs.mkdirSync(blockchainDir, { recursive: true });
  }
  
  // Save contract info for automatic loading
  fs.writeFileSync(
    path.join(blockchainDir, 'contract_info.json'),
    JSON.stringify(contractData, null, 2)
  );
  
  console.log('MedicalRecords deployed at:', medicalRecords.address);
  console.log('Contract info saved to app/blockchain/contract_info.json');
};


