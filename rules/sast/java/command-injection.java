class CommandDemo {
    Process runUnsafeRuntime(String host) throws Exception {
        // ruleid: sast.java.command-injection
        return Runtime.getRuntime().exec("ping -c 1 " + host);
    }

    Process runUnsafeShell(String userCmd) throws Exception {
        // ruleid: sast.java.command-injection
        return new ProcessBuilder("sh", "-c", userCmd).start();
    }

    Process runSafeProcessBuilder(String userDir) throws Exception {
        // ok: sast.java.command-injection
        return new ProcessBuilder("ls", "-la", userDir).start();
    }

    Process runSafeStaticRuntime() throws Exception {
        // ok: sast.java.command-injection
        return Runtime.getRuntime().exec("uptime");
    }
}
