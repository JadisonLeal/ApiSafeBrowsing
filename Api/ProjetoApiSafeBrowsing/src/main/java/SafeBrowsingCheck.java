import java.io.FileInputStream;
import java.io.IOException;
import java.net.HttpURLConnection;
import java.net.URL;
import java.util.Properties;
import java.util.Scanner;

import org.json.JSONArray;
import org.json.JSONObject;

public class SafeBrowsingCheck {

    public static void main(String[] args) throws IOException {
        if(args.length == 0) {
            System.out.println("Use: java SafeBrowsingCheck <URL>");
            return;
        }

        String siteUrl = args[0];

        // Carregar chave da Safe Browsing API do arquivo .env
        Properties props = new Properties();
        try (FileInputStream fis = new FileInputStream("Arquivo.env")) {
            props.load(fis);
        }
        String apiKey = props.getProperty("GSB_API_KEY");
        if(apiKey == null || apiKey.isEmpty()) {
            System.out.println("Chave da Safe Browsing API não encontrada no .env");
            return;
        }

        // URL da requisição à API
        String endpoint = "https://safebrowsing.googleapis.com/v4/threatMatches:find?key=" + apiKey;

        // Montar JSON da requisição
        JSONObject requestJson = new JSONObject();

        JSONObject client = new JSONObject();
        client.put("clientId", "site-auditor");
        client.put("clientVersion", "1.0");
        requestJson.put("client", client);

        JSONObject threatInfo = new JSONObject();
        threatInfo.put("threatTypes", new JSONArray()
                .put("MALWARE")
                .put("SOCIAL_ENGINEERING")
                .put("UNWANTED_SOFTWARE")
                .put("POTENTIALLY_HARMFUL_APPLICATION"));
        threatInfo.put("platformTypes", new JSONArray().put("ANY_PLATFORM"));
        threatInfo.put("threatEntryTypes", new JSONArray().put("URL"));

        // threatEntries com a URL a verificar
        JSONArray threatEntries = new JSONArray();
        JSONObject entry = new JSONObject();
        entry.put("url", siteUrl);
        threatEntries.put(entry);

        threatInfo.put("threatEntries", threatEntries);
        requestJson.put("threatInfo", threatInfo);

        // Enviar requisição HTTP POST
        URL url = new URL(endpoint);
        HttpURLConnection conn = (HttpURLConnection) url.openConnection();
        conn.setRequestMethod("POST");
        conn.setDoOutput(true);
        conn.setRequestProperty("Content-Type", "application/json");

        conn.getOutputStream().write(requestJson.toString().getBytes("UTF-8"));

        // Ler resposta
        Scanner scanner = new Scanner(conn.getInputStream());
        StringBuilder response = new StringBuilder();
        while(scanner.hasNextLine()) {
            response.append(scanner.nextLine());
        }
        scanner.close();

        JSONObject responseJson = new JSONObject(response.toString());

        // Verificar se há ameaças
        if(responseJson.has("matches")) {
            System.out.println("⚠️ Site SUSPEITO detectado!");
            JSONArray matches = responseJson.getJSONArray("matches");
            for(int i = 0; i < matches.length(); i++) {
                JSONObject match = matches.getJSONObject(i);
                System.out.println("- Tipo de ameaça: " + match.getString("threatType"));
                System.out.println("- Plataforma: " + match.getString("platformType"));
                System.out.println("- Entrada: " + match.getJSONObject("threat").getString("url"));
                System.out.println();
            }
        } else {
            System.out.println("✅ Site seguro segundo Google Safe Browsing.");
        }
    }
}
