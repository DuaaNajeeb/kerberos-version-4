package structurproject1232541.networkprojectone;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.net.*;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;

public class AuthenticationServer {
    private static ArrayList<User> users;
    private static String KTGS = "tgssecret";
    private static final SecretKey Ktgs = new SecretKeySpec(DES.processKey(KTGS), "DES");

    private static int port;

    public AuthenticationServer(int port) {
        this.port = port;
    }

    public static void start() throws Exception {
        users = new ArrayList<>();
        users.add(new User("Duaa", "1230915"));
        users.add(new User("Batoul", "1232541"));
        users.add(new User("Mamoun", "789456"));
        users.add(new User("Ahmed", "123789"));

        ServerSocket serverSocket = new ServerSocket(port);
        System.out.println("AS started on port " + port);

        while (true) {
            Socket client = null;
            try {
                client = serverSocket.accept();
                System.out.println("Client connected: " + client.getInetAddress().getHostAddress());

                InputStream in = client.getInputStream();
                OutputStream out = client.getOutputStream();

                String ADc = client.getInetAddress().getHostAddress();

                // Take bytes from client and turn them into a String
                byte[] buffer = new byte[1024];
                int bytesRead = in.read(buffer);
                if (bytesRead <= 2) {
                    throw new IllegalArgumentException("Invalid request from client");
                }

                String message = new String(buffer, 2, bytesRead - 2, StandardCharsets.UTF_8); // skip first two protocol bytes

                // Process request and get encrypted response
                byte[] responseBytes = processRequest(message, ADc);

                // Encode response as Base64 for safe transmission
                String response = Base64.getEncoder().encodeToString(responseBytes);

                // Send response to client
                out.write(response.getBytes(StandardCharsets.UTF_8));
                out.flush();

                System.out.println("Response sent to client");

            } catch (Exception ex) {
                // handle any errors for this client but keep the server running
                System.err.println("Error handling client: " + ex.getMessage());
                ex.printStackTrace();
            } finally {
                // always close the client socket
                if (client != null) {
                    try {
                        client.close();
                    } catch (IOException e) {
                        System.err.println("Failed to close client socket: " + e.getMessage());
                    }
                }
            }
        }

    }

    // In this method im going to do msg(2):  AS → C : E(Kc, [Kc,tgs ‖ IDtgs ‖ TS2 ‖ Lifetime2 ‖ Tickettgs]).
    public static byte[] processRequest(String request, String ADc) {
        // Split request to get IDC || IDtgs || TS1
        String[] parts = request.split("\\|\\|");
        if (parts.length < 3) {
            throw new IllegalArgumentException("Malformed request: " + request);
        }
        String IDC = parts[0];
        String IDtgs = parts[1];
        String TS1 = parts[2];

        // -AS verifies the client (using stored password info):
        String clientPassword = getClientPassword(IDC);
        if (clientPassword == null) {
            throw new IllegalArgumentException("Unknown client: " + IDC);
        }

        // -Kc (derived from user’s password)
        SecretKey Kc = DES.getKeyFromPassword(clientPassword);

        // -Kc,tgs: session key shared between C and TGS
        SecretKey Kc_tgs = generateKcTgs();
        String Kc_TgsString = Base64.getEncoder().encodeToString(Kc_tgs.getEncoded());

        // -Create Ticket_tgs (Ticket-Granting Ticket): E(Ktgs, [Kc_tgs || IDc || ADc || IDtgs || TS2 || Lifetime2])
        long TS2 = System.currentTimeMillis();
        final long TICKET_LIFETIME = 300000; // 5min

        String ticket_tgsNotEnc = Kc_TgsString + "||" + IDC + "||" + ADc + "||" + IDtgs + "||" + TS2 + "||" + TICKET_LIFETIME;
        byte[] ticket_tgsNotEncBytes = ticket_tgsNotEnc.getBytes(StandardCharsets.UTF_8);
        byte[] encryptedTicketTgs = DES.E(ticket_tgsNotEncBytes, Ktgs.getEncoded());

        // -AS → C: encrypt with Kc
        String responseString = Kc_TgsString + "||" + IDC + "||" + TS2 + "||" + TICKET_LIFETIME + "||" +
                Base64.getEncoder().encodeToString(encryptedTicketTgs);
        return DES.E(responseString.getBytes(StandardCharsets.UTF_8), Kc.getEncoded());
    }

    public static String getClientPassword(String IDC) {
        for (User u : users) {
            if (u.getUsername().equalsIgnoreCase(IDC)) {
                return u.getPassword();
            }
        }
        return null;
    }

    private static SecretKey generateKcTgs() {
        return DES.generateRandomKey();
    }

    public static void main(String[] args) throws Exception {
        start();
    }
}
