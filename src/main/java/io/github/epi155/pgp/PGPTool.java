package io.github.epi155.pgp;

import io.github.epi155.pgp.cli.Cli;
import io.github.epi155.pgp.cli.CliException;
import io.github.epi155.pgp.log.AppLog;
import io.github.epi155.pgp.model.KeyGenOptions;
import io.github.epi155.pgp.ui.MainFrame;
import org.bouncycastle.jce.provider.BouncyCastleProvider;

import javax.swing.*;
import javax.swing.plaf.metal.MetalLookAndFeel;
import java.security.Security;
import java.util.ArrayList;
import java.util.List;

public class PGPTool {
    public static void main(String[] args) {
        AppLog.init();
        Security.addProvider(new BouncyCastleProvider());

        boolean privateExtensions = false;
        boolean curve448 = false;
        KeyGenOptions keyGenOptions = new KeyGenOptions();
        List<String> filtered = new ArrayList<>();
        for (String arg : args) {
            if (arg.equals("-p") || arg.equals("--private")) {
                privateExtensions = true;
            } else if (arg.equals("--curve448")) {
                curve448 = true;
            } else if (arg.equals("--v6")) {
                keyGenOptions.v6 = true;
            } else if (arg.equals("--pqc")) {
                keyGenOptions.pqc = true;
            } else if (arg.equals("--pqc-high")) {
                keyGenOptions.pqcHigh = true;
            } else if (arg.equals("--pqc-enc-subkey")) {
                keyGenOptions.pqcEncSubkey = true;
            } else {
                filtered.add(arg);
            }
        }
        String[] rest = filtered.toArray(new String[0]);

        if (rest.length > 0 && Cli.isCommand(rest[0])) {
            AppLog.setGuiDisabled(true);
            try {
                System.exit(runCli(rest, privateExtensions, curve448, keyGenOptions));
            } finally {
                AppLog.setGuiDisabled(false);
            }
            return;
        }
        boolean showKeyTab = false;
        boolean advanced = false;
        for (String arg : rest) {
            switch (arg) {
                case "-h":
                case "--help":
                    printHelp();
                    return;
                case "-k":
                case "--key":
                    showKeyTab = true;
                    break;
                case "-a":
                case "--advanced":
                    advanced = true;
                    break;
                default:
                    System.err.println("Unknown option: " + arg);
                    System.err.println("Use -h or --help for usage.");
                    return;
            }
        }

        Security.addProvider(new BouncyCastleProvider());

        try {
            UIManager.setLookAndFeel(new MetalLookAndFeel());
        } catch (Exception e) {
            try {
                UIManager.setLookAndFeel(UIManager.getSystemLookAndFeelClassName());
            } catch (Exception ignored) {}
        }

        boolean keyTab = showKeyTab;
        boolean adv = advanced;
        boolean priv = privateExtensions;
        boolean cv448 = curve448;
        KeyGenOptions kgo = keyGenOptions;
        SwingUtilities.invokeLater(() -> {
            MainFrame frame = new MainFrame(keyTab, adv, priv, cv448, kgo);
            frame.setVisible(true);
        });
    }

    private static int runCli(String[] args, boolean privateExtensions, boolean curve448,
                              KeyGenOptions keyGenOptions) {
        try {
            return Cli.run(args, privateExtensions, curve448, keyGenOptions);
        } catch (CliException e) {
            AppLog.error("CLI failure: " + e.getMessage(), e);
            System.err.println("pgp-tool: " + e.getMessage());
            if (e.isUsage()) {
                System.err.println("Run 'pgp-tool --help' for usage.");
            }
            return e.isUsage() ? 2 : 1;
        } catch (Exception e) {
            AppLog.error("CLI failure: " + e.getMessage(), e);
            System.err.println("pgp-tool: " + (e.getMessage() != null ? e.getMessage() : e.toString()));
            return 1;
        }
    }

    private static void printHelp() {
        System.out.println("PGP Tool - Graphical PGP encryption/decryption utility");
        System.out.println();
        System.out.println("Usage: pgp-tool [OPTIONS]");
        System.out.println();
        System.out.println("Options:");
        System.out.println("  -k, --key        Enable the Key generation tab");
        System.out.println("  -a, --advanced   Enable advanced multi-signer, multi-layer encryption");
        System.out.println("                    and multiple user IDs for key generation");
        System.out.println("  -p, --private    Enable private extension algorithms (Serpent,");
        System.out.println("                    ChaCha20-Poly1305, ASCON ciphers, XZ compression,");
        System.out.println("                    SHA3 hashes)");
        System.out.println("  --curve448       Enable Ed448/X448 key generation (not yet supported by gpg);");
        System.out.println("                    read/verify of Ed448 material is always on");
        System.out.println("  --v6             Generate version 6 keys (RFC 9580, experimental)");
        System.out.println("  --pqc            Generate a v6 post-quantum key set (RFC 9980):");
        System.out.println("                    ML-DSA-65+Ed25519 / ML-KEM-768+X25519");
        System.out.println("  --pqc-high       Generate the larger v6 post-quantum set:");
        System.out.println("                    ML-DSA-87+Ed448 / ML-KEM-1024+X448");
        System.out.println("  --pqc-enc-subkey Add an ML-KEM-768+X25519 encryption subkey to a v4 key");
        System.out.println("  -h, --help       Show this help message and exit");
        System.out.println();
        System.out.println("Batch mode (no GUI):");
        System.out.println("  -l, --list <keyring.asc>...");
        System.out.println("  -g, --generate ...");
        System.out.println("  -e, --encrypt ...");
        System.out.println("  -d, --decrypt ...");
        System.out.println("  Run a batch command with -h or --help for its options, e.g. pgp-tool -e --help");
    }
}