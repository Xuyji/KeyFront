package media.drm;

import media.drm.tools.Demo;
import media.drm.tools.LoadTest;

import java.util.Arrays;

public final class App {
    public static void main(String[] args) throws Exception {
        String cmd = args.length == 0 ? "demo" : args[0];
        String[] rest = Arrays.copyOfRange(args, Math.min(1, args.length), args.length);
        switch (cmd) {
            case "demo" -> Demo.main(rest);
            case "loadtest" -> LoadTest.main(rest);
            default -> System.err.println("usage: java -jar keyfront.jar [demo | loadtest [devices] [concurrency] [seconds] [sealed|clearkey]]");
        }
    }
}
