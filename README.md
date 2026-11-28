# Kerberos Authentication System 🔐

A Java-based implementation of a simplified **Kerberos authentication protocol** designed to demonstrate secure client-server authentication using **tickets, session keys, and symmetric encryption**.

## 📌 Overview

This project implements the main concepts behind the **Kerberos authentication protocol**, allowing clients to securely authenticate with a server without sending their password directly over the network.

The system uses authentication servers and encrypted tickets to establish trusted communication between clients and services.

The project also includes an implementation of **DES (Data Encryption Standard)** for symmetric encryption.

## 🏗️ Project Structure

| File                        | Description                                                             |
| --------------------------- | ----------------------------------------------------------------------- |
| `AuthenticationServer.java` | Handles user authentication and issues authentication tickets.          |
| `TicketGrantingServer.java` | Validates authentication requests and generates service tickets.        |
| `Server.java`               | Represents the protected service/server that clients want to access.    |
| `Client.java`               | Represents the client requesting authentication and access to services. |
| `User.java`                 | Contains user information and authentication-related data.              |
| `DES.java`                  | Provides DES-based encryption and decryption functionality.             |

## 🔄 Authentication Flow

The project follows a simplified Kerberos authentication flow:

```text
              ┌─────────────────────┐
              │       Client        │
              └──────────┬──────────┘
                         │
                         │ 1. Authentication Request
                         ▼
              ┌─────────────────────┐
              │ Authentication      │
              │ Server              │
              └──────────┬──────────┘
                         │
                         │ 2. Ticket + Session Key
                         ▼
              ┌─────────────────────┐
              │       Client        │
              └──────────┬──────────┘
                         │
                         │ 3. Ticket Request
                         ▼
              ┌─────────────────────┐
              │ Ticket Granting     │
              │ Server             │
              └──────────┬──────────┘
                         │
                         │ 4. Service Ticket
                         ▼
              ┌─────────────────────┐
              │       Client        │
              └──────────┬──────────┘
                         │
                         │ 5. Access Request
                         ▼
              ┌─────────────────────┐
              │       Server        │
              └─────────────────────┘
```

### Authentication Steps

1. The **Client** sends an authentication request to the **Authentication Server**.
2. The **Authentication Server** verifies the user's credentials.
3. A session key and authentication ticket are generated.
4. The **Client** uses the ticket to communicate with the **Ticket Granting Server**.
5. The **Ticket Granting Server** validates the ticket and generates a service ticket.
6. The **Client** presents the service ticket to the target **Server**.
7. The **Server** verifies the ticket and grants access to the authenticated client.

## 🔐 Encryption

The project includes a custom implementation of **DES (Data Encryption Standard)** to demonstrate symmetric-key encryption.

DES is used to encrypt sensitive authentication information and tickets exchanged between the different components.

> **Note:** DES is considered cryptographically insecure for modern applications and should not be used for real-world security. It is included here for educational purposes and to demonstrate the underlying concepts of symmetric encryption.

## 🛠️ Technologies Used

* **Java**
* **Object-Oriented Programming (OOP)**
* **Client-Server Architecture**
* **Kerberos Authentication Concepts**
* **Symmetric-Key Cryptography**
* **DES Encryption**
* **Authentication Tickets**
* **Session Keys**



> Depending on the implementation and configuration, the order or required arguments may need to be adjusted.

## 🎯 Project Goals

The main goals of this project are to:

* Understand how **Kerberos authentication** works.
* Demonstrate authentication without transmitting passwords directly to services.
* Understand the concept of **authentication tickets**.
* Implement communication between clients and multiple servers.
* Demonstrate the use of **session keys**.
* Understand the role of symmetric encryption in secure authentication.
* Practice implementing security concepts using Java.

## 📚 Educational Purpose

This project was developed for educational purposes to demonstrate the fundamental concepts of the **Kerberos authentication protocol** and symmetric cryptography.

It is intended as a simplified implementation for learning and experimentation and **should not be considered a production-ready authentication system**.

## 👨‍💻 Authors
Doaa Badwan and Batoul Zaq
** for extra info there is a full report about the process
Developed as a Java project for studying:



⭐ If you found this project useful, feel free to star the repository!
