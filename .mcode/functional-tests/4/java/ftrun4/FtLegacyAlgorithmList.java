package ftrun4;

import java.security.Security;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Iterator;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Set;

/**
 * Oracle: reproduces the unmodified (baseline 3e36dab) AlgorithmRegistry +
 * AlgorithmRegistryCLI output, computed directly from Security.getAlgorithms,
 * without any org.jasypt class. (Copied from milestone 1 ftrun.FtLegacyAlgorithmList.)
 */
public final class FtLegacyAlgorithmList {

    public static void main(final String[] args) {
        final List digests = new ArrayList(Security.getAlgorithms("MessageDigest"));
        Collections.sort(digests);
        final Set digestAlgos = Collections.unmodifiableSet(new LinkedHashSet(digests));

        final List ciphers = new ArrayList(Security.getAlgorithms("Cipher"));
        Collections.sort(ciphers);
        final LinkedHashSet pbeAlgos = new LinkedHashSet();
        final Iterator it = ciphers.iterator();
        while (it.hasNext()) {
            final String algo = (String) it.next();
            if (algo != null && algo.startsWith("PBE")) {
                pbeAlgos.add(algo);
            }
        }
        System.out.println();
        System.out.println("DIGEST ALGORITHMS:   " + digestAlgos);
        System.out.println();
        System.out.println("PBE ALGORITHMS:      " + Collections.unmodifiableSet(pbeAlgos));
        System.out.println();
    }

    private FtLegacyAlgorithmList() {
    }

}
