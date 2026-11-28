package structurproject1232541.networkprojectone;

import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

public class ServiceServer {
	// KTGS الخاص بالسيرفر و ما بكون لل kv
	private static final String KV = "mailserv";
	// بدي احول كلمة السر الى 8 بايت لتناسب الالجورثيم تبعت الديس
	private static final byte[] kv_key = DES.processKey(KV);

	private static int port;

	public ServiceServer(int port) {
		this.port = port;
	}

	public static void start() throws Exception {
		ServerSocket serverSocket = new ServerSocket(port);
		System.out.println("Service server starting on port " + port + "...");

		while (true) {
			Socket client = serverSocket.accept();
			System.out.println("Client connected to service server");

			InputStream in = client.getInputStream();
			byte[] buffer = new byte[4096];
			int bytesRead = in.read(buffer);

			// if the message is empty continue
			if (bytesRead <= 0) continue;

			// we need to convert the message and split it
			String data = new String(buffer, 2, bytesRead - 2, StandardCharsets.UTF_8);
			String[] partsOfMessage = data.split("\\|\\|");

			if (partsOfMessage.length < 2) {
				serverSocket.close();
				throw new Exception("Malformed request! Stopping server.");
			}

			String ticketUsingBase64 = partsOfMessage[0]; // --> ticket Base64 using KV
			String authenticator = partsOfMessage[1];

			// now we need to get the session key decrypt the ticket using the server key
			String contentOfTheTicket = decryptTheTicket(ticketUsingBase64);
			if (contentOfTheTicket == null) {
				serverSocket.close();
				throw new Exception("Failed to decrypt ticket. Stopping server.");
			}

			String[] partOfTheTicket = contentOfTheTicket.split("\\|\\|");
			if (partOfTheTicket.length < 3) {
				serverSocket.close();
				throw new Exception("Malformed ticket! Stopping server.");
			}

			String sessionKey = partOfTheTicket[0]; // --> get KV
			String userName = partOfTheTicket[1];   // -> the user name from the ticket
			String clientIpInTheTicket = partOfTheTicket[2]; // --> IP from ticket

			// to prevent the replay attack
			String realClientIp = client.getInetAddress().getHostAddress();
			if (!realClientIp.equals(clientIpInTheTicket)) {
				serverSocket.close();
				throw new Exception("Mismatch IP address! Stopping server.");
			}

			try {
				// بدي افك تشفير authenticator
				byte[] sessionKeyBytes = Base64.getDecoder().decode(sessionKey);
				byte[] decryptAuthentication = DES.D(Base64.getDecoder().decode(authenticator), sessionKeyBytes);
				String authenticationContent = new String(decryptAuthentication, StandardCharsets.UTF_8);
				String userNameAuth = authenticationContent.split("\\|\\|")[0];

				// المقارنة اذا الاسم يلي في التيكيت هو نفسه يلي موجود في الاوثنتكيتر
				if (userName.equals(userNameAuth)) {

					// read message sent by client (Hello message)
					InputStream msgIn = client.getInputStream();
					byte[] msgBuffer = new byte[1024];
					int msgBytes = msgIn.read(msgBuffer);

					if (msgBytes == -1) {
						throw new IOException("Client closed connection");
					}

					String clientMessage = new String(msgBuffer, 0, msgBytes, StandardCharsets.UTF_8);

					System.out.println("Message From the user("+userName + "): " + clientMessage);

					// send response back to client
					OutputStream out = client.getOutputStream();
					out.write(("Message received from " + userName+"\nThe Message is: "+clientMessage).getBytes(StandardCharsets.UTF_8));
					out.flush();

				} else {
					serverSocket.close();
					throw new Exception("User authentication failed. Stopping server.");
				}

			} catch (Exception e) {
				serverSocket.close();
				throw new Exception("Failed to process authenticator: " + e.getMessage() + "\nStopping server.");
			}
		}
	}

	// method to decrypt only ticket
	public static String decryptTheTicket(String ticket) {
		try {
			byte[] tickets = Base64.getDecoder().decode(ticket);
			byte[] decryption = DES.D(tickets, kv_key); // decryption using KV
			return new String(decryption, StandardCharsets.UTF_8);
		} catch (Exception e) {
			return null;
		}
	}

	public static void main(String[] args) throws Exception {
		start();
	}
}
