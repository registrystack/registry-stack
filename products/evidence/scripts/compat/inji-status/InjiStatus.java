import io.mosip.vercred.vcverifier.CredentialsVerifier;
import io.mosip.vercred.vcverifier.constants.CredentialFormat;
import java.io.ByteArrayOutputStream;
import java.nio.charset.StandardCharsets;
import java.util.logging.Logger;
import java.util.logging.SimpleFormatter;
import java.util.logging.StreamHandler;
import org.json.JSONObject;

// Run the Android archive's public entry point with the same arguments as
// RNVCVerifierModule.getVerificationSummary. The unsupported-format warning
// distinguishes an empty map from a successful status check.
class InjiStatus {
    public static void main(String[] args) throws Exception {
        var credential = new String(System.in.readAllBytes(), StandardCharsets.UTF_8);
        var verifier = new CredentialsVerifier();
        var log = Logger.getLogger(CredentialsVerifier.class.getName());
        var messages = new ByteArrayOutputStream();
        var capture = new StreamHandler(messages, new SimpleFormatter());
        log.setUseParentHandlers(false);
        log.addHandler(capture);
        var summary = verifier.verifyAndGetCredentialStatus(credential, CredentialFormat.DC_SD_JWT);
        capture.flush();
        if (!messages.toString().contains("Credential status checking not supported for this credential format")) {
            throw new IllegalStateException("Expected the unsupported status warning for DC_SD_JWT");
        }
        var result = summary.getVerificationResult();
        if (!result.getVerificationStatus() || !result.getVerificationMessage().isEmpty()
                || !result.getVerificationErrorCode().isEmpty() || !summary.getCredentialStatus().isEmpty()) {
            throw new IllegalStateException("Expected successful verification with no status result");
        }
        System.out.println(new JSONObject()
                .put("verificationStatus", result.getVerificationStatus())
                .put("verificationMessage", result.getVerificationMessage())
                .put("verificationErrorCode", result.getVerificationErrorCode())
                .put("credentialStatus", summary.getCredentialStatus()));
    }
}
