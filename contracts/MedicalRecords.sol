// SPDX-License-Identifier: MIT
pragma solidity ^0.8.19;

import "@openzeppelin/contracts/access/Ownable.sol";
import "@openzeppelin/contracts/security/ReentrancyGuard.sol";

contract MedicalRecords is Ownable, ReentrancyGuard {
    
    struct MedicalRecord {
        uint256 id;
        bytes32 patientId;
        address doctorAddress;
        string encryptedData; // Encrypted medical data
        uint256 timestamp;
        bool isActive;
    }
    
    struct Patient {
        bytes32 patientId;
        address patientAddress;
        bool isRegistered;
        uint256[] recordIds;
    }
    
    // Mappings
    mapping(bytes32 => Patient) public patients;
    mapping(uint256 => MedicalRecord) public medicalRecords;
    mapping(address => bool) public authorizedDoctors;
    mapping(address => bool) public authorizedAdmins;
    
    // Arrays for iteration
    bytes32[] public patientIds;
    uint256[] public recordIds;
    
    // Counters
    uint256 private recordCounter;
    
    // Events
    event PatientRegistered(bytes32 indexed patientId, address indexed patientAddress);
    event MedicalRecordAdded(uint256 indexed recordId, bytes32 indexed patientId, address indexed doctorAddress);
    event MedicalRecordUpdated(uint256 indexed recordId, address indexed doctorAddress);
    event DoctorAuthorized(address indexed doctorAddress);
    event DoctorRevoked(address indexed doctorAddress);
    event AdminAuthorized(address indexed adminAddress);
    event AdminRevoked(address indexed adminAddress);
    
    // Modifiers
    modifier onlyAuthorizedDoctor() {
        require(authorizedDoctors[msg.sender] || authorizedAdmins[msg.sender], "Not authorized doctor");
        _;
    }
    
    modifier onlyAuthorizedAdmin() {
        require(authorizedAdmins[msg.sender], "Not authorized admin");
        _;
    }
    
    modifier patientExists(bytes32 _patientId) {
        require(patients[_patientId].isRegistered, "Patient not registered");
        _;
    }
    
    modifier recordExists(uint256 _recordId) {
        require(medicalRecords[_recordId].id != 0, "Record does not exist");
        _;
    }
    
    constructor() {
        recordCounter = 1;
        // Contract deployer becomes the first admin
        authorizedAdmins[msg.sender] = true;
    }
    
    // Admin functions
    function authorizeDoctor(address _doctorAddress) external onlyAuthorizedAdmin {
        require(_doctorAddress != address(0), "Invalid doctor address");
        authorizedDoctors[_doctorAddress] = true;
        emit DoctorAuthorized(_doctorAddress);
    }
    
    function revokeDoctor(address _doctorAddress) external onlyAuthorizedAdmin {
        authorizedDoctors[_doctorAddress] = false;
        emit DoctorRevoked(_doctorAddress);
    }
    
    function authorizeAdmin(address _adminAddress) external onlyOwner {
        require(_adminAddress != address(0), "Invalid admin address");
        authorizedAdmins[_adminAddress] = true;
        emit AdminAuthorized(_adminAddress);
    }
    
    function revokeAdmin(address _adminAddress) external onlyOwner {
        authorizedAdmins[_adminAddress] = false;
        emit AdminRevoked(_adminAddress);
    }
    
    // Patient registration
    function registerPatient(bytes32 _patientId, address _patientAddress) 
        external 
        onlyAuthorizedAdmin 
        nonReentrant 
    {
        require(_patientId != bytes32(0), "Invalid patient ID");
        require(_patientAddress != address(0), "Invalid patient address");
        require(!patients[_patientId].isRegistered, "Patient already registered");
        
        patients[_patientId] = Patient({
            patientId: _patientId,
            patientAddress: _patientAddress,
            isRegistered: true,
            recordIds: new uint256[](0)
        });
        
        patientIds.push(_patientId);
        emit PatientRegistered(_patientId, _patientAddress);
    }
    
    // Medical record functions
    function addMedicalRecord(
        bytes32 _patientId,
        string calldata _encryptedData
    ) 
        external 
        onlyAuthorizedDoctor 
        patientExists(_patientId) 
        nonReentrant 
        returns (uint256) 
    {
        require(bytes(_encryptedData).length > 0, "Empty medical data");
        
        uint256 newRecordId = recordCounter;
        recordCounter++;
        
        medicalRecords[newRecordId] = MedicalRecord({
            id: newRecordId,
            patientId: _patientId,
            doctorAddress: msg.sender,
            encryptedData: _encryptedData,
            timestamp: block.timestamp,
            isActive: true
        });
        
        patients[_patientId].recordIds.push(newRecordId);
        recordIds.push(newRecordId);
        
        emit MedicalRecordAdded(newRecordId, _patientId, msg.sender);
        return newRecordId;
    }
    
    function updateMedicalRecord(
        uint256 _recordId,
        string calldata _encryptedData
    ) 
        external 
        onlyAuthorizedDoctor 
        recordExists(_recordId) 
        nonReentrant 
    {
        require(bytes(_encryptedData).length > 0, "Empty medical data");
        require(medicalRecords[_recordId].isActive, "Record is not active");
        
        // Only the original doctor or admin can update
        require(
            medicalRecords[_recordId].doctorAddress == msg.sender || 
            authorizedAdmins[msg.sender], 
            "Not authorized to update this record"
        );
        
        medicalRecords[_recordId].encryptedData = _encryptedData;
        medicalRecords[_recordId].timestamp = block.timestamp;
        
        emit MedicalRecordUpdated(_recordId, msg.sender);
    }
    
    function deactivateMedicalRecord(uint256 _recordId) 
        external 
        onlyAuthorizedAdmin 
        recordExists(_recordId) 
    {
        medicalRecords[_recordId].isActive = false;
    }
    
    // View functions
    function getPatientRecords(bytes32 _patientId) 
        external 
        view 
        patientExists(_patientId) 
        returns (uint256[] memory) 
    {
        return patients[_patientId].recordIds;
    }
    
    function getMedicalRecord(uint256 _recordId) 
        external 
        view 
        recordExists(_recordId) 
        returns (
            uint256 id,
            bytes32 patientId,
            address doctorAddress,
            string memory encryptedData,
            uint256 timestamp,
            bool isActive
        ) 
    {
        MedicalRecord memory record = medicalRecords[_recordId];
        return (
            record.id,
            record.patientId,
            record.doctorAddress,
            record.encryptedData,
            record.timestamp,
            record.isActive
        );
    }
    
    function getPatientRecordCount(bytes32 _patientId) 
        external 
        view 
        patientExists(_patientId) 
        returns (uint256) 
    {
        return patients[_patientId].recordIds.length;
    }
    
    function getTotalRecords() external view returns (uint256) {
        return recordIds.length;
    }
    
    function getTotalPatients() external view returns (uint256) {
        return patientIds.length;
    }
    
    function isPatientRegistered(bytes32 _patientId) external view returns (bool) {
        return patients[_patientId].isRegistered;
    }
    
    function isDoctorAuthorized(address _doctorAddress) external view returns (bool) {
        return authorizedDoctors[_doctorAddress];
    }
    
    function isAdminAuthorized(address _adminAddress) external view returns (bool) {
        return authorizedAdmins[_adminAddress];
    }
}


