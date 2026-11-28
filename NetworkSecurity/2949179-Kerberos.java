package structurproject1232541.networkprojectone;

import javafx.application.Application;
import javafx.application.Platform;
import javafx.geometry.Insets;
import javafx.geometry.Pos;
import javafx.scene.Scene;
import javafx.scene.control.*;
import javafx.scene.image.Image;
import javafx.scene.image.ImageView;
import javafx.scene.layout.BorderPane;
import javafx.scene.layout.GridPane;
import javafx.scene.layout.VBox;
import javafx.stage.Stage;

import java.io.IOException;

public class Kerberos extends Application {
    @Override
    public void start(Stage stage) throws IOException {
        BorderPane root = mainBorderPane();


        Scene scene = new Scene(root, 320, 240);
        stage.setTitle("Kerberos");
        stage.setScene(scene);
        stage.setMaximized(true);
        stage.getIcons().add(new Image("server.png"));
        stage.show();
    }


    public static BorderPane mainBorderPane() {
        BorderPane mainPane = new BorderPane();

        mainPane.setStyle("-fx-background-color: #E6F2FA;");
        mainPane.setPadding(new Insets(30));

        //Title
        Label title = new Label("Kerberos");
        title.setStyle("-fx-background-color: #faecbf; " +
                "-fx-background-radius: 20; " +
                "-fx-border-color: #f3d9a2; " +
                "-fx-border-width: 5; " +
                "-fx-border-radius: 20; " +
                "-fx-font-family: 'Comic Sans MS'; " +
                "-fx-font-size: 30px; " +
                "-fx-text-fill: #6e4d01;");
        title.setAlignment(Pos.CENTER);
        title.setPadding(new Insets(10));
        BorderPane.setAlignment(title, Pos.CENTER);


        mainPane.setTop(title);


        VBox vBox = new VBox();
        vBox.setPadding(new Insets(10));
        vBox.setSpacing(40);
        vBox.setAlignment(Pos.CENTER);
        vBox.setStyle("-fx-background-color: #faecbf; " +
                "-fx-background-radius: 20; " +
                "-fx-border-color: #f3d9a2; " +
                "-fx-border-width: 5; " +
                "-fx-border-radius: 20; "
        );
        vBox.setAlignment(Pos.CENTER);
        vBox.setMaxSize(400, 240);


        String style = "-fx-background-color: #E6F2FA;" +
                "-fx-background-radius: 10;" + "-fx-border-color: #BBD8E8;" + "-fx-border-radius: 10;" + "-fx-border-width: 5;" + "-fx-font-family: 'Comic Sans MS';" + "-fx-font-size: 14px;" + "-fx-text-fill: #2A4D69;";

        Label vBoxTitle = new Label("Enter your username and password");
        vBoxTitle.setStyle(style);
        vBoxTitle.setAlignment(Pos.CENTER);
        vBoxTitle.setPadding(new Insets(10));


        GridPane grid = new GridPane();
        grid.setHgap(10);
        grid.setVgap(10);
        grid.setAlignment(Pos.CENTER);

        Label userNamelbl = new Label("Username");
        userNamelbl.setStyle("-fx-font-family: 'Comic Sans MS';" + "-fx-font-size: 14px;" + "-fx-text-fill: #2A4D69;");
        TextField userNameText = new TextField();
        userNameText.setPromptText("e.g. Duaa");

        Label passlbl = new Label("Password");
        passlbl.setStyle("-fx-font-family: 'Comic Sans MS';" + "-fx-font-size: 14px;" + "-fx-text-fill: #2A4D69;");
        TextField passText = new TextField();
        passText.setPromptText("Password");


        grid.add(userNamelbl, 0, 0);
        grid.add(userNameText, 1, 0);

        grid.add(passlbl, 0, 1);
        grid.add(passText, 1, 1);


        Button btn = new Button("Login", new ImageView(new Image("login.png")));
        btn.setStyle(style);
        btn.setPadding(new Insets(10));
        btn.setAlignment(Pos.CENTER);
        btn.setOnAction(e -> {
            handleLoginButton(userNameText, passText);
        });

        vBox.getChildren().addAll(vBoxTitle, grid, btn);


        mainPane.setCenter(vBox);
        return mainPane;
    }

    private static boolean serversStarted = false;

    private static void handleLoginButton(TextField userNameText, TextField passText) {
        String username = userNameText.getText().trim();
        String password = passText.getText().trim();

        if (username.isEmpty() || password.isEmpty()) {
            Alert alert = new Alert(Alert.AlertType.WARNING);
            alert.setTitle("Warning");
            alert.setHeaderText(null);
            alert.setContentText("Please enter both username and password!");
            alert.showAndWait();
            return;
        }

        // Start servers if not already running
        if (!serversStarted) {
            new Thread(() -> {
                KerberosSystem.startAllServers();
                serversStarted = true;
            }).start();
        }

        // Client connection thread
        new Thread(() -> {
            try {
                // Wait until servers are likely ready
                int waitTime = 0;
                while (!serversStarted && waitTime < 5000) { // max 5s wait
                    Thread.sleep(50);
                    waitTime += 50;
                }

                // Run the client after servers are ready
                Client client = new Client(username, password);
                String serviceResponse = Client.requestService(); // <- make sure your Client returns response

                Platform.runLater(() -> {
                    Stage serviceStage = new Stage();
                    serviceStage.setTitle("Service Response");
                    VBox vBox = new VBox(10);
                    vBox.setAlignment(Pos.CENTER);
                    vBox.setPadding(new Insets(10));
                    vBox.setStyle("-fx-background-color: #E6F2FA;");


                    //Title
                    Label title = new Label("Server Response");
                    title.setStyle("-fx-background-color: #faecbf; " +
                            "-fx-background-radius: 20; " +
                            "-fx-border-color: #f3d9a2; " +
                            "-fx-border-width: 5; " +
                            "-fx-border-radius: 20; " +
                            "-fx-font-family: 'Comic Sans MS'; " +
                            "-fx-font-size: 30px; " +
                            "-fx-text-fill: #6e4d01;");
                    title.setAlignment(Pos.CENTER);
                    title.setPadding(new Insets(10));
                    BorderPane.setAlignment(title, Pos.CENTER);

                    TextArea textArea = new TextArea();
                    textArea.setMaxSize(400, 200);
                    textArea.setStyle("-fx-background-color: #E6F2FA;" +
                            "-fx-background-radius: 10;" + "-fx-border-color: #BBD8E8;" + "-fx-border-radius: 10;" + "-fx-border-width: 5;" + "-fx-font-family: 'Comic Sans MS';" + "-fx-font-size: 14px;" + "-fx-text-fill: #2A4D69;"
);

                    vBox.getChildren().addAll(title, textArea);
                    textArea.setEditable(false);
                    textArea.setText(serviceResponse);
                    Scene scene = new Scene(vBox, 400, 200);
                    serviceStage.setScene(scene);
                    serviceStage.setMaximized(true);
                    serviceStage.getIcons().add(new Image("server.png"));
                    serviceStage.show();
                });

            } catch (Exception ex) {
                Platform.runLater(() -> {
                    Alert alert = new Alert(Alert.AlertType.ERROR);
                    alert.setTitle("Error");
                    alert.setHeaderText(null);
                    alert.setContentText("Failed to connect or authenticate:\n" + ex.getMessage());
                    alert.showAndWait();
                });
            }
        }).start();
    }


    public static void main(String[] args) {
        launch();
    }
}