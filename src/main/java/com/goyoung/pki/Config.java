package com.goyoung.pki;

import java.io.IOException;
import java.io.InputStream;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Properties;

/** CA configuration: built-in defaults, overridden by {@code <home>/pki.properties} when present. */
public final class Config {
    public static final String FILE_NAME = "pki.properties";

    private final Path home;
    private final Properties props = new Properties();

    public Config(Path home) {
        this.home = home;
        try (InputStream in = Config.class.getResourceAsStream("/pki-defaults.properties")) {
            props.load(in);
            Path override = home.resolve(FILE_NAME);
            if (Files.exists(override)) {
                try (InputStream o = Files.newInputStream(override)) {
                    props.load(o);
                }
            }
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    public Path home() {
        return home;
    }

    public String get(String key) {
        String v = props.getProperty(key);
        if (v == null) {
            throw new IllegalArgumentException("Missing configuration key: " + key);
        }
        return v.trim();
    }

    public int getInt(String key) {
        return Integer.parseInt(get(key));
    }

    public Config set(String key, String value) {
        props.setProperty(key, value);
        return this;
    }
}
