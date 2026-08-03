CY376: Network Monitoring, Security and Auditing — End-of-Semester Project

Student Name: Prince Yamoah  
Index Number: FCM.41.018.253.23
Class Code: CY3  
Track: Blue Team  
GitHub Repository:https://github.com/yamoahprince/CY376-ICS-Security-Audit.git 

 Project Overview
This project establishes a security audit and risk assessment framework for Operational Technology (OT) networks utilizing legacy equipment, demonstrated through a simulated Blue Team scenario of the AngloGold ore processing plant. It identifies real-world protocol vulnerabilities in captured industrial traffic and proposes a zero-trust network segmentation architecture, built to the Purdue Model, as a primary compensating control. Key outcomes included validating firewall policies that successfully isolated critical process zones while preserving authorized operator and historian access

Tools & Technologies Used
- Cisco Packet Tracer / VMware Workstation
- Wireshark & NetworkMiner
- MS Excel

Repository Structure
- `configs/`: Network device and security configuration files
- `docs/`: Contains the final project report PDF (`CY376_Report.pdf`)
- `evidence/`: Packet captures, log files, and visual screenshot evidence
- `scripts/`: Custom scripts and automation code

Execution & Setup
1. Load the network topology/virtual machines in your environment.
2. Apply the configuration files located in the `configs/` folder.
3. Run custom scripts from the `src/` directory to observe network security outputs.

Evidence & Documentation
All audit logs, packet analysis, and detailed findings are documented in `docs/CY376_Report.pdf`.