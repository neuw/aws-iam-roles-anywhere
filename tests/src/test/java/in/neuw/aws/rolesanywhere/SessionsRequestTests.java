package in.neuw.aws.rolesanywhere;

import in.neuw.aws.rolesanywhere.credentials.IAMRolesAnywhereSessionsCredentialsProvider;
import in.neuw.aws.rolesanywhere.props.AwsRolesAnywhereProperties;
import org.bouncycastle.asn1.x500.X500Name;
import org.bouncycastle.asn1.x509.BasicConstraints;
import org.bouncycastle.asn1.x509.Extension;
import org.bouncycastle.asn1.x509.KeyUsage;
import org.bouncycastle.cert.jcajce.JcaX509CertificateConverter;
import org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder;
import org.bouncycastle.openssl.jcajce.JcaPEMWriter;
import org.bouncycastle.operator.jcajce.JcaContentSignerBuilder;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import software.amazon.awssdk.http.AbortableInputStream;
import software.amazon.awssdk.http.ExecutableHttpRequest;
import software.amazon.awssdk.http.HttpExecuteRequest;
import software.amazon.awssdk.http.HttpExecuteResponse;
import software.amazon.awssdk.http.SdkHttpClient;
import software.amazon.awssdk.http.SdkHttpResponse;
import software.amazon.awssdk.utils.IoUtils;
import tools.jackson.databind.json.JsonMapper;

import java.io.ByteArrayInputStream;
import java.io.StringWriter;
import java.math.BigInteger;
import java.nio.charset.StandardCharsets;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.Signature;
import java.security.cert.CertPathValidator;
import java.security.cert.CertificateFactory;
import java.security.cert.PKIXParameters;
import java.security.cert.TrustAnchor;
import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.Collections;
import java.util.Date;
import java.util.HexFormat;
import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Checks the request that actually leaves the library, the http client is replaced by one which only records it.
 */
class SessionsRequestTests {

    private static KeyPair leafKeys;
    private static X509Certificate root;
    private static X509Certificate first;
    private static X509Certificate second;
    private static X509Certificate leafOfFirst;
    private static X509Certificate leafOfSecond;

    @BeforeAll
    static void certificates() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        KeyPair rootKeys = generator.generateKeyPair();
        KeyPair firstKeys = generator.generateKeyPair();
        KeyPair secondKeys = generator.generateKeyPair();
        leafKeys = generator.generateKeyPair();
        root = issue("CN=Root", rootKeys, "CN=Root", rootKeys, true);
        first = issue("CN=Intermediate 1", firstKeys, "CN=Root", rootKeys, true);
        second = issue("CN=Intermediate 2", secondKeys, "CN=Intermediate 1", firstKeys, true);
        leafOfFirst = issue("CN=leaf", leafKeys, "CN=Intermediate 1", firstKeys, false);
        leafOfSecond = issue("CN=leaf", leafKeys, "CN=Intermediate 2", secondKeys, false);
    }

    @Test
    void sendsEveryIntermediate() throws Exception {
        RecordingHttpClient client = call(null, leafOfSecond, second, first, root);

        List<X509Certificate> sent = new ArrayList<>();
        for (String part : client.header("X-Amz-X509-Chain").split(",")) {
            sent.add(parse(Base64.getDecoder().decode(part)));
        }
        assertEquals(Arrays.asList(second, first), sent);

        // leaf + what was sent must be enough to reach the root
        List<X509Certificate> path = new ArrayList<>();
        path.add(leafOfSecond);
        path.addAll(sent);
        PKIXParameters parameters = new PKIXParameters(Collections.singleton(new TrustAnchor(root, null)));
        parameters.setRevocationEnabled(false);
        CertPathValidator.getInstance("PKIX")
                .validate(CertificateFactory.getInstance("X.509").generateCertPath(path), parameters);

        assertTrue(client.signatureMatches(leafOfSecond));
    }

    @Test
    void singleIntermediateIsSentAsBefore() throws Exception {
        RecordingHttpClient client = call(null, leafOfFirst, first, root);

        assertEquals(base64(pem(first)), client.header("X-Amz-X509-Chain"));
        assertTrue(client.signatureMatches(leafOfFirst));
    }

    @Test
    void noChainHeaderWithoutIntermediates() throws Exception {
        RecordingHttpClient client = call(null, leafOfFirst);

        assertNull(client.header("X-Amz-X509-Chain"));
        assertTrue(client.signatureMatches(leafOfFirst));
    }

    @Test
    void sendsRoleSessionNameOnlyWhenProvided() throws Exception {
        RecordingHttpClient client = call("billing-service", leafOfFirst);

        assertTrue(client.body.contains("\"roleSessionName\":\"billing-service\""));
        assertTrue(client.signatureMatches(leafOfFirst));
        assertFalse(call(null, leafOfFirst).body.contains("roleSessionName"));
        assertFalse(call(" ", leafOfFirst).body.contains("roleSessionName"));
    }

    private static RecordingHttpClient call(String roleSessionName, X509Certificate... chain) throws Exception {
        StringBuilder chainPem = new StringBuilder();
        for (X509Certificate certificate : chain) {
            chainPem.append(pem(certificate));
        }
        AwsRolesAnywhereProperties properties = new AwsRolesAnywhereProperties();
        properties.setRoleArn("role");
        properties.setProfileArn("profile");
        properties.setTrustAnchorArn("anchor");
        properties.setRegion("ap-south-1");
        properties.setDurationSeconds(3600);
        properties.setRoleSessionName(roleSessionName);
        properties.setEncodedX509Certificate(base64(chainPem.toString()));
        properties.setEncodedPrivateKey(base64(pem(leafKeys.getPrivate())));

        RecordingHttpClient client = new RecordingHttpClient();
        new IAMRolesAnywhereSessionsCredentialsProvider.Builder(properties, new JsonMapper())
                .sdkHttpClient(client)
                .build()
                .resolveCredentials();
        return client;
    }

    private static X509Certificate issue(String subject, KeyPair keys, String issuer, KeyPair issuerKeys, boolean ca) throws Exception {
        long now = System.currentTimeMillis();
        JcaX509v3CertificateBuilder builder = new JcaX509v3CertificateBuilder(new X500Name(issuer), BigInteger.valueOf(System.nanoTime()),
                new Date(now - 60_000), new Date(now + 3_600_000), new X500Name(subject), keys.getPublic());
        builder.addExtension(Extension.basicConstraints, true, new BasicConstraints(ca));
        builder.addExtension(Extension.keyUsage, true, new KeyUsage(ca ? KeyUsage.keyCertSign | KeyUsage.cRLSign : KeyUsage.digitalSignature));
        return parse(new JcaX509CertificateConverter()
                .getCertificate(builder.build(new JcaContentSignerBuilder("SHA256withRSA").build(issuerKeys.getPrivate()))).getEncoded());
    }

    private static X509Certificate parse(byte[] encoded) throws Exception {
        return (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(encoded));
    }

    private static String pem(Object value) throws Exception {
        StringWriter writer = new StringWriter();
        try (JcaPEMWriter pemWriter = new JcaPEMWriter(writer)) {
            pemWriter.writeObject(value);
        }
        return writer.toString();
    }

    private static String base64(String value) {
        return Base64.getEncoder().encodeToString(value.getBytes(StandardCharsets.UTF_8));
    }

    private static class RecordingHttpClient implements SdkHttpClient {

        private HttpExecuteRequest request;
        private String body;

        @Override
        public ExecutableHttpRequest prepareRequest(HttpExecuteRequest httpExecuteRequest) {
            request = httpExecuteRequest;
            return new ExecutableHttpRequest() {
                @Override
                public HttpExecuteResponse call() throws java.io.IOException {
                    body = IoUtils.toUtf8String(request.contentStreamProvider().get().newStream());
                    String response = "{\"credentialSet\":[{\"credentials\":{\"accessKeyId\":\"id\",\"secretAccessKey\":\"TOP-SECRET\","
                            + "\"sessionToken\":\"TOP-SECRET\",\"expiration\":\"2053-05-17T03:43:42Z\"}}]}";
                    return HttpExecuteResponse.builder()
                            .response(SdkHttpResponse.builder().statusCode(201).build())
                            .responseBody(AbortableInputStream.create(new ByteArrayInputStream(response.getBytes(StandardCharsets.UTF_8))))
                            .build();
                }

                @Override
                public void abort() {
                    // nothing to abort
                }
            };
        }

        @Override
        public void close() {
            // nothing to close
        }

        String header(String name) {
            return request.httpRequest().firstMatchingHeader(name).orElse(null);
        }

        /**
         * Rebuilds what was signed only from what was sent, the way the service has to do it.
         */
        boolean signatureMatches(X509Certificate leaf) throws Exception {
            String authorization = header("Authorization");
            String signedHeaders = authorization.replaceAll(".*SignedHeaders=([^,]+),.*", "$1").toLowerCase();
            String scope = authorization.replaceAll(".*Credential=\\d+/([^,]+),.*", "$1");
            StringBuilder canonical = new StringBuilder("POST\n/sessions\n\n");
            for (String name : signedHeaders.split(";")) {
                String value = name.equals("host") ? request.httpRequest().host() : header(name);
                canonical.append(name).append(':').append(value).append('\n');
            }
            canonical.append('\n').append(signedHeaders).append('\n').append(sha256(body));
            String toSign = authorization.substring(0, authorization.indexOf(' ')) + "\n" + header("X-Amz-Date") + "\n" + scope + "\n"
                    + sha256(canonical.toString());
            Signature signature = Signature.getInstance("SHA256withRSA");
            signature.initVerify(leaf.getPublicKey());
            signature.update(toSign.getBytes(StandardCharsets.UTF_8));
            return signature.verify(HexFormat.of().parseHex(authorization.replaceAll(".*Signature=", "")));
        }

        private static String sha256(String value) throws Exception {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(value.getBytes(StandardCharsets.UTF_8)));
        }
    }
}
