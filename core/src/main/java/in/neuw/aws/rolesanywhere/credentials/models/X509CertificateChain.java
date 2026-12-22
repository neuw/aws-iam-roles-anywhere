package in.neuw.aws.rolesanywhere.credentials.models;

import lombok.AccessLevel;
import lombok.Getter;
import lombok.Setter;
import lombok.experimental.Accessors;

import java.security.cert.X509Certificate;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

/**
 * This class is primarily needed for a chain of certs in case of the client cert was signed by an intermediate instead of root.
 * There can be any number of intermediates between the leaf and the root.
 */
@Getter
@Setter
@Accessors(chain = true)
public class X509CertificateChain {

    private String base64EncodedCertificate;
    private X509Certificate rootCACertificate;
    private X509Certificate leafCertificate;

    @Getter(AccessLevel.NONE)
    @Setter(AccessLevel.NONE)
    private final List<X509Certificate> intermediateCACertificates = new ArrayList<>();

    /**
     * @return all the intermediates, in the order they were provided, never null
     */
    public List<X509Certificate> getIntermediateCACertificates() {
        return Collections.unmodifiableList(intermediateCACertificates);
    }

    public X509CertificateChain addIntermediateCACertificate(final X509Certificate certificate) {
        this.intermediateCACertificates.add(certificate);
        return this;
    }

    /**
     * @return the first intermediate, or null when there is none.
     * Use {@link #getIntermediateCACertificates()} for the complete list.
     */
    public X509Certificate getIntermediateCACertificate() {
        return intermediateCACertificates.isEmpty() ? null : intermediateCACertificates.get(0);
    }

    /**
     * Replaces all the intermediates with the one provided, null clears them.
     * Use {@link #addIntermediateCACertificate(X509Certificate)} to add more than one.
     */
    public X509CertificateChain setIntermediateCACertificate(final X509Certificate certificate) {
        this.intermediateCACertificates.clear();
        if (certificate != null) {
            this.intermediateCACertificates.add(certificate);
        }
        return this;
    }

}
