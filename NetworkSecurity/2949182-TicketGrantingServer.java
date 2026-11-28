package structurproject1232541.networkprojectone;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.ServerSocket;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

public class TicketGrantingServer {

    // Ktgs: shared between the TGS server and the AS server
    private static String KTGS = "tgssecret";
    private static final SecretKey KtgsKey = new SecretKeySpec(DES.processKey(KTGS), "DES");

    // Kv: shared between TGS and the service Server
    private static final String KV = "mailserv";
    private static final SecretKey KvKey = new SecretKeySpec(DES.processKey(KV), "DES");

    private static int port;

    public TicketGrantingServer(int port) {
        this.port = port;
    }

    // TGS → C : E(Kc,tgs, [Kc,v ‖ IDv ‖ TS4 ‖ Ticket_v])
    public static void start() throws Exception {
        ServerSocket tgsSocket = new ServerSocket(port);
        System.out.println("TGS Server started on port " + port);

        while (true) {
            Socket client = tgsSocket.accept();
            System.out.println("Client connected to TGS");

            InputStream in = client.getInputStream();
            OutputStream out = client.getOutputStream();

            String ADc = client.getInetAddress().getHostAddress();

            byte[] buffer = new byte[4096];
            int bytesRead = in.read(buffer);

            if (bytesRead <= 2) {
                tgsSocket.close();
                throw new Exception("Empty request received. Stopping TGS.");
            }

            String request = new String(buffer, 2, bytesRead - 2, StandardCharsets.UTF_8);
            System.out.println("Request received from client");

            byte[] response;
            try {
                response = processRequest(request, ADc);
            } catch (Exception e) {
                tgsSocket.close();
                throw new Exception("Unauthorized or invalid request: " + e.getMessage() + "\nStopping TGS.");
            }

            String responseBase64 = Base64.getEncoder().encodeToString(response);
            out.write(responseBase64.getBytes(StandardCharsets.UTF_8));
            out.flush();

            System.out.println("Service ticket sent to client");
            client.close();
        }
    }

    // msg(4): TGS → C : E(Kc,tgs, [Kc,v ‖ IDv ‖ TS4 ‖ Ticket_v])
    public static byte[] processRequest(String request, String ADc) throws Exception {
        // Split request to get IDv ‖ Ticket_tgs ‖ Authenticator_c
        String[] parts = request.split("\\|\\|");
        if (parts.length < 3) {
            throw new IllegalArgumentException("Malformed request: " + request);
        }
        String IDv = parts[0];
        String ticketTgsBase64 = parts[1];
        String authenticatorBase64 = parts[2];

        // decrypt Ticket_tgs using KTGS (only AS & TGS know it)
        byte[] ticketBytes = Base64.getDecoder().decode(ticketTgsBase64);
        byte[] decryptedTicket = DES.D(ticketBytes, KtgsKey.getEncoded());
        String ticket = new String(decryptedTicket, StandardCharsets.UTF_8);

        // Ticket: Kc_tgs || IDc || ADc || IDtgs || TS2 || Lifetime2
        String[] ticketParts = ticket.split("\\|\\|");
        if (ticketParts.length < 6) {
            throw new IllegalArgumentException("Malformed ticket");
        }

        String Kc_tgsBase64 = ticketParts[0];
        String IDc = ticketParts[1];
        String ADc_ticket = ticketParts[2];
        String IDtgs = ticketParts[3];
        long TS2 = Long.parseLong(ticketParts[4]);
        long lifetime2 = Long.parseLong(ticketParts[5]);

        // Verification
        if (!IDtgs.equals("tgs_service")) throw new IllegalArgumentException("Wrong TGS identity");
        if (!ADc_ticket.equals(ADc)) throw new IllegalArgumentException("Client address mismatch");
        long now = System.currentTimeMillis();
        if (now > TS2 + lifetime2) throw new IllegalArgumentException("Ticket expired");

        // Kc_tgs
        byte[] kcTgsBytes = Base64.getDecoder().decode(Kc_tgsBase64);
        SecretKey Kc_tgs = new SecretKeySpec(kcTgsBytes, "DES");

        // Verify Authenticator
        byte[] authBytes = Base64.getDecoder().decode(authenticatorBase64);
        byte[] decryptedAuth = DES.D(authBytes, Kc_tgs.getEncoded());
        String authenticator = new String(decryptedAuth, StandardCharsets.UTF_8);

        String[] authParts = authenticator.split("\\|\\|");
        String IDc_auth = authParts[0];
        long TS3 = Long.parseLong(authParts[1]);

        if (!IDc.equals(IDc_auth)) throw new IllegalArgumentException("IDc mismatch");
        if (Math.abs(now - TS3) > 300000) throw new SecurityException("Authenticator expired");

        // Generate session key between client and service V
        SecretKey Kc_v = generateKcv();

        long TS4 = System.currentTimeMillis();
        long lifetime4 = 300000;

        String ticketVBase64 = generateTicketv(Kc_v, IDc, ADc, IDv, TS4, lifetime4);
        String KcVString = Base64.getEncoder().encodeToString(Kc_v.getEncoded());

        String responseToClient = KcVString + "||" + IDv + "||" + TS4 + "||" + ticketVBase64;

        return DES.E(responseToClient.getBytes(StandardCharsets.UTF_8), Kc_tgs.getEncoded());
    }

    private static SecretKey generateKcv() {
        return DES.generateRandomKey();
    }

    public static String generateTicketv(SecretKey Kc_v, String IDc, String ADc, String IDv, long TS4, long lifetime4) {
        String KcVString = Base64.getEncoder().encodeToString(Kc_v.getEncoded());
        String ticketV_NotEnc = KcVString + "||" + IDc + "||" + ADc + "||" + IDv + "||" + TS4 + "||" + lifetime4;
        byte[] ticketVBytes = ticketV_NotEnc.getBytes(StandardCharsets.UTF_8);
        byte[] encryptedTicketV = DES.E(ticketVBytes, KvKey.getEncoded());
        return Base64.getEncoder().encodeToString(encryptedTicketV);
    }

    public static void main(String[] args) throws Exception {
        start();
    }
}
