package media.drm;

/** A request failure with an HTTP status and a stable error code (sent as an RFC 9457 problem). */
public class ApiException extends RuntimeException {
    public final int status;
    public final String code;

    public ApiException(int status, String code, String detail) {
        super(detail);
        this.status = status;
        this.code = code;
    }
}
