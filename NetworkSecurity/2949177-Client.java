package structurproject1232541.networkprojectone;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.io.*;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

public class Client {

    private static String IDC;
    private static String password;
    private static final String IDtgs = "tgs_service";

    public Client(String IDC, String password) {
        this.IDC = IDC;
        this.password = password;
    }

    // This method runs the full Kerberos flow and returns the V server response
    public static String requestService() throws Exception {

        // Step 1: Connect to AS
        try (Socket socketAs = new Socket("localhost", 7000)) {
            InputStream in = socketAs.getInputStream();
            OutputStream out = socketAs.getOutputStream();

            // send request to AS: IDC || IDtgs || TS1
            String requestFromClient = IDC + "||" + IDtgs + "||" + System.currentTimeMillis();


            byte[] messageBytes = requestFromClient.getBytes(StandardCharsets.UTF_8);
            byte[] finalRequest = new byte[messageBytes.length + 2];
            System.arraycopy(messageBytes, 0, finalRequest, 2, messageBytes.length);
            System.out.println("Step 1 --> Request sent to AS :)");

            out.write(finalRequest);
            out.flush();

            // receive response from AS
            byte[] buffer = new byte[2048];
            int byteRead = in.read(buffer);

            if (byteRead == -1) {
                throw new IOException("AS server closed connection");
            }

            String responseInBase64 = new String(buffer, 0, byteRead, StandardCharsets.UTF_8);
            byte[] encryptedResponse = Base64.getDecoder().decode(responseInBase64);

            // extract Kc from password stored at client
            SecretKey clientKeyServer = DES.getKeyFromPassword(password);
            byte[] decryptedData;

            // decrypt AS response
            decryptedData = DES.D(encryptedResponse, clientKeyServer.getEncoded());

            String answer = new String(decryptedData, StandardCharsets.UTF_8);
            System.out.println("Successful process :) " + answer);

            // split the response to get session key and ticketTgs
            String[] part = answer.split("\\|\\|");
            if (part.length < 5) {
                throw new IOException("Malformed response from AS");
            }

            String sessionKey = part[0];
            String ticketTgs = part[4];

            byte[] sessionKeys = Base64.getDecoder().decode(sessionKey);
            SecretKey kcTGS = new SecretKeySpec(sessionKeys, "DES");
            String authenticator = getAuthenticator(kcTGS);

            // Step 2: Connect to TGS
            try (Socket socketTGS = new Socket("localhost", 8000)) {
                InputStream inTGS = socketTGS.getInputStream();
                OutputStream outTGS = socketTGS.getOutputStream();

                String requestToTGS = "MailServer||" + ticketTgs + "||" + authenticator;

                byte[] messageBytesTGS = requestToTGS.getBytes(StandardCharsets.UTF_8);
                byte[] finalRequestTGS = new byte[messageBytesTGS.length + 2];
                System.arraycopy(messageBytesTGS, 0, finalRequestTGS, 2, messageBytesTGS.length);

                outTGS.write(finalRequestTGS);
                outTGS.flush();
                System.out.println("Step 3 --> Request sent to TGS :)");

                // read response from TGS
                byte[] bufferTGS = new byte[4096];
                int bytesReadTGS = inTGS.read(bufferTGS);

                if (bytesReadTGS == -1) {
                    throw new IOException("TGS closed connection");
                }

                String responseBase64 = new String(bufferTGS, 0, bytesReadTGS, StandardCharsets.UTF_8);
                byte[] encryptedResponseV = Base64.getDecoder().decode(responseBase64);

                byte[] decryptedTGSResponse = DES.D(encryptedResponseV, kcTGS.getEncoded());

                String responseString = new String(decryptedTGSResponse, StandardCharsets.UTF_8);
                System.out.println("Decrypted TGS Response: " + responseString);

                String[] parts = responseString.split("\\|\\|");
                if (parts.length < 4) {
                    throw new IOException("Malformed response from TGS");
                }

                String KcV_Base64 = parts[0];
                String TicketV_Base64 = parts[3];

                byte[] KcV_Bytes = Base64.getDecoder().decode(KcV_Base64);
                SecretKey kcV = new SecretKeySpec(KcV_Bytes, "DES");

                System.out.println("Extracted Kc,v length: " + KcV_Bytes.length + "\nTicket_v Base64: " + TicketV_Base64);

                // Step 3: Connect to Service V
                try (Socket socketV = new Socket("localhost", 9000)) {
                    OutputStream outputV = socketV.getOutputStream();
                    InputStream inputV = socketV.getInputStream();

                    String authenticatorV = IDC + "||" + System.currentTimeMillis();
                    byte[] authEncrypted = DES.E(authenticatorV.getBytes(StandardCharsets.UTF_8), kcV.getEncoded());
                    String authenticatorVBase64 = Base64.getEncoder().encodeToString(authEncrypted);

                    String requestToV = TicketV_Base64 + "||" + authenticatorVBase64;

                    byte[] requestBytes = requestToV.getBytes(StandardCharsets.UTF_8);
                    byte[] finalRequestV = new byte[requestBytes.length + 2];
                    System.arraycopy(requestBytes, 0, finalRequestV, 2, requestBytes.length);

                    outputV.write(finalRequestV);
                    outputV.flush();
                    System.out.println("Step 5 --> Request sent to server V :)");

                    // message to Service V
                    String clientMessage = "Hello <3";
                    outputV.write(clientMessage.getBytes(StandardCharsets.UTF_8));
                    outputV.flush();


                    // read response from V
                    byte[] bufferV = new byte[1024];
                    int bytesReadV = inputV.read(bufferV);
                    if (bytesReadV == -1) {
                        throw new IOException("Service V closed connection");
                    }

                    String serviceResponse = new String(bufferV, 0, bytesReadV, StandardCharsets.UTF_8);
                    System.out.println("Service V Response: " + serviceResponse);

                    return serviceResponse;
                }
            }

        }
    }

    // build the authenticator from the answer that we get
    public static String getAuthenticator(SecretKey kcTGS) throws Exception {
        String Authenticator = IDC + "||" + System.currentTimeMillis();
        byte[] authen = DES.E(Authenticator.getBytes(StandardCharsets.UTF_8), kcTGS.getEncoded());
        return Base64.getEncoder().encodeToString(authen);
    }

    public static void main(String[] args) throws Exception {
        String response = requestService();
        System.out.println("Final Service Response: " + response);
    }
}
