# Android DNS Tunneling PoC

> **Disclaimer:** This project is strictly for educational and research purposes. It demonstrates how DNS tunneling can be used for data exfiltration and code infiltration on Android devices. Do not use this tool on any system or network without explicit permission. The author is not responsible for any misuse or damage caused by this software.

## 📌 Overview
This repository contains a Proof of Concept (PoC) illustrating bidirectional hidden communication between an Android application and a custom DNS server. It showcases how malicious actors might bypass traditional firewall rules by tunneling data through DNS queries and responses.

## 🏗️ Architecture
The project is divided into two main components:
1.  **Android Client:** An Android application that acts as the compromised device. It encodes data (exfiltration) into DNS queries and decodes instructions (infiltration) received from the DNS responses, dynamically loading and executing the injected `.dex` payloads.
2.  **Python DNS Server:** A custom-built authoritative DNS server that listens for incoming queries. It decodes exfiltrated data and dynamically compiles Java payloads (converting `MaliciousPayload.java` to a `.dex` file via `java-compiler.py`) to send back to the client through the DNS tunnel for execution.

## 🛠️ Tech Stack
* **Mobile Client:** Android SDK, Java
* **Backend Server:** Python
* **Networking:** DNS protocol (UDP Port 53)

## 📁 Repository Structure
```text
.
├── app/                      # Android application source code (UI, background services, DNS logic)
├── gradle/                   # Gradle wrapper files
├── server/                   # Python DNS server scripts
│   ├── server-dns.py         # Main DNS listener and response handler
│   ├── java-compiler.py      # Auxiliary script to compile .java into .dex formats
│   └── MaliciousPayload.java # Java payload to be compiled and sent through the tunnel
├── build.gradle              # Project-level build configuration
└── README.md
```

## Getting Started

### Prerequisites
To successfully run this PoC, you need the following tools installed and configured:

* **Android Studio & SDK:** To build the client APK and provide the necessary build tools.
* **Java Development Kit (JDK):** Provides the `javac` tool required to compile `MaliciousPayload.java` into a `.class` file.
* **Android SDK Build-Tools:** Provides the `d8` tool required to convert the `.class` file into the Dalvik Executable (`.dex`) format.
* **Python 3.x:** To run the custom DNS server and compilation scripts.

> **⚠️ Important Configuration:**
> The `java-compiler.py` script relies on `javac` and `d8`. You must ensure both tools are added to your system's environment variables (`PATH`), or manually update the `java-compiler.py` script with the absolute paths to these executables on your machine.
> * `d8` is typically located at: `.../Android/Sdk/build-tools/<version>/d8`

### 1. Running the Server and Compiler
Navigate to the server directory. The main script will handle listening for DNS queries and calling the auxiliary compiler script when a payload needs to be generated.

Since the server binds to port 53 (standard DNS port), it requires root/administrator privileges.

```bash
cd server
sudo python3 server-dns.py
```
### 2. Building and Running the Android App
1. Open the project in Android Studio.
2. Locate the networking configuration in the app and point the target DNS server IP/Domain to the machine running your Python server.
3. Build the project and install the APK on an emulator or physical Android device.
4. Launch the application to initiate the DNS tunnel. The server will dynamically compile `MaliciousPayload.java` to a `.dex` file and infiltrate it through the DNS responses.

## 🤝 Contributing
Contributions, issues, and feature requests are welcome!