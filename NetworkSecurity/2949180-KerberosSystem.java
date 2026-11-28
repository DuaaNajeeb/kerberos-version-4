package structurproject1232541.networkprojectone;

public class KerberosSystem {

    private static boolean serversStarted = false;

    public static void startAllServers() {
        if (serversStarted) return;

        // AS Server
        new Thread(() -> {
            try {
                new AuthenticationServer(7000).start();
            } catch (Exception e) {
                System.err.println("AS Server failed: " + e.getMessage());
                e.printStackTrace();
            }
        }).start();

        // TGS Server
        new Thread(() -> {
            try {
                new TicketGrantingServer(8000).start();
            } catch (Exception e) {
                System.err.println("TGS Server failed: " + e.getMessage());
                e.printStackTrace();
            }
        }).start();

        // Service V Server
        new Thread(() -> {
            try {
                new ServiceServer(9000).start();
            } catch (Exception e) {
                System.err.println("Service Server failed: " + e.getMessage());
                e.printStackTrace();
            }
        }).start();

        serversStarted = true;
        System.out.println("AS, TGS, and V servers threads started");
    }
}
