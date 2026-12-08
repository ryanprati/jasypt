package ftrun;

/** Variant registered through META-INF/services in the test-built jar. */
public class FtServiceLoadedCryptoProvider extends FtRecordingCryptoProvider {

    protected String marker() {
        return "SERVICELOADER";
    }

}
