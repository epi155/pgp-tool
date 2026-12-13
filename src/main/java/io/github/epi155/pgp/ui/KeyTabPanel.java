package io.github.epi155.pgp.ui;

import io.github.epi155.pgp.model.GeneratedKey;
import io.github.epi155.pgp.model.KeyConfig;
import io.github.epi155.pgp.model.KeyGenOptions;
import io.github.epi155.pgp.model.PGPKeyInfo;
import io.github.epi155.pgp.service.KeyGeneratorService;
import io.github.epi155.pgp.service.KeyringLoader;
import org.bouncycastle.bcpg.ArmoredOutputStream;
import org.bouncycastle.openpgp.PGPPublicKeyRing;
import org.bouncycastle.openpgp.PGPSecretKeyRing;

import javax.swing.*;
import javax.swing.border.TitledBorder;
import java.awt.*;
import java.io.File;
import java.io.FileOutputStream;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;

public class KeyTabPanel extends JPanel {

    private static final String[] MASTER_ALGOS = {
            "RSA 2048", "RSA 3072", "RSA 4096", "EC secp256r1", "EC secp384r1", "EC secp521r1",
            "EC brainpoolP256r1", "EC brainpoolP384r1", "EC brainpoolP512r1", "Ed25519", "Ed448"};
    private static final String[] SUBKEY_ALGOS = {
            "RSA 2048", "RSA 3072", "RSA 4096", "EC secp256r1", "EC secp384r1", "EC secp521r1",
            "EC brainpoolP256r1", "EC brainpoolP384r1", "EC brainpoolP512r1", "Ed25519", "Ed448",
            "X25519", "X448"};
    /** RFC 9980 signing algorithms; only offered when v6 is enabled. */
    private static final String[] PQC_SIGN_ALGOS = {
            "ML-DSA-65+Ed25519", "ML-DSA-87+Ed448",
            "SLH-DSA-SHAKE-128s", "SLH-DSA-SHAKE-128f", "SLH-DSA-SHAKE-256s"};
    /** RFC 9980 KEM algorithm that may also be used on a v4 key. */
    private static final String KEM_768 = "ML-KEM-768+X25519";
    private static final String KEM_1024 = "ML-KEM-1024+X448";

    private final JTextField userIdField;
    private final List<UserIDRow> uidRows = new ArrayList<>();
    private final JComboBox<String> masterAlgoCombo;
    private final JComboBox<String> masterExpCombo;
    private final JCheckBox masterCertifyCb;
    private final JCheckBox masterSignCb;
    private final JCheckBox masterEncryptCb;
    private final JPanel subKeysPanel;
    private final List<SubKeyRow> subKeyRows = new ArrayList<>();
    private final JButton generateBtn;
    private final KeyTreePanel treePanel;
    private final JButton savePubBtn;
    private final JButton savePrivBtn;

    private GeneratedKey generatedKey;
    private JPanel extraUidsPanel;
    private final boolean curve448Enabled;
    private final boolean advanced;
    private final KeyGenOptions options;
    private JCheckBox v6CheckBox;
    private JLabel v6Warning;

    public KeyTabPanel(boolean advanced, boolean curve448Enabled) {
        this(advanced, curve448Enabled, new KeyGenOptions());
    }

    public KeyTabPanel(boolean advanced, boolean curve448Enabled, KeyGenOptions options) {
        this.curve448Enabled = curve448Enabled;
        this.advanced = advanced;
        this.options = options != null ? options : new KeyGenOptions();
        setLayout(new BorderLayout(10, 10));
        setBorder(BorderFactory.createEmptyBorder(10, 10, 10, 10));

        JPanel configPanel = new JPanel(new GridBagLayout());
        GridBagConstraints c = new GridBagConstraints();
        c.insets = new Insets(3, 3, 3, 3);
        c.fill = GridBagConstraints.HORIZONTAL;
        c.anchor = GridBagConstraints.WEST;

        c.gridx = 0; c.gridy = 0; c.gridwidth = 2;
        configPanel.add(new JLabel("User ID (e.g. Alice Smith <alice@example.com>):"), c);

        c.gridy = 1;
        userIdField = new JTextField(40);
        configPanel.add(userIdField, c);

        int gy = 2;
        if (advanced) {
            extraUidsPanel = new JPanel();
            extraUidsPanel.setLayout(new BoxLayout(extraUidsPanel, BoxLayout.Y_AXIS));
            JButton addUidBtn = new JButton("+ Add User ID");
            addUidBtn.addActionListener(e -> addUserIDRow());
            JPanel extraWrapper = new JPanel(new BorderLayout());
            extraWrapper.add(extraUidsPanel, BorderLayout.NORTH);
            extraWrapper.add(addUidBtn, BorderLayout.SOUTH);
            c.gridy = gy; c.gridwidth = 2;
            configPanel.add(extraWrapper, c);
            gy++;
        } else {
            extraUidsPanel = null;
        }
        c.gridy = gy; c.gridwidth = 2;
        configPanel.add(Box.createVerticalStrut(10), c);
        gy++;

        if (advanced || options.requiresV6()) {
            JPanel v6Panel = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 2));
            v6CheckBox = new JCheckBox("Generate version 6 key (RFC 9580, experimental)",
                    options.requiresV6());
            v6CheckBox.setToolTipText("v6 keys carry a 256-bit fingerprint and may use v2 SEIPD;"
                    + " gpg cannot read them yet");
            v6CheckBox.addActionListener(e -> refreshAlgoCombos());
            v6Panel.add(v6CheckBox);
            v6Warning = new JLabel("<html><span style='color:#B06000'>v6/PQC keys are experimental:"
                    + " gpg does not read them, Sequoia 2.4+ does.</span></html>");
            v6Warning.setVisible(v6CheckBox.isSelected());
            v6Panel.add(v6Warning);
            c.gridy = gy; c.gridwidth = 2;
            configPanel.add(v6Panel, c);
            gy++;
        }

        c.gridy = gy; c.gridwidth = 1;
        TitledBorder masterBorder = BorderFactory.createTitledBorder("Master Key");
        JPanel masterPanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 2));
        masterPanel.setBorder(masterBorder);

        masterAlgoCombo = new JComboBox<>(masterAlgos());
        masterAlgoCombo.addActionListener(e -> updateMasterCheckboxes());
        masterPanel.add(new JLabel("Type:"));
        masterPanel.add(masterAlgoCombo);

        masterExpCombo = new JComboBox<>(expirationOptions());
        masterPanel.add(new JLabel("Expiry:"));
        masterPanel.add(masterExpCombo);

        masterCertifyCb = new JCheckBox("Certify", true);
        masterSignCb = new JCheckBox("Sign", true);
        masterEncryptCb = new JCheckBox("Encrypt", false);
        masterPanel.add(masterCertifyCb);
        masterPanel.add(masterSignCb);
        masterPanel.add(masterEncryptCb);
        updateMasterCheckboxes();
        configPanel.add(masterPanel, c);
        gy++;

        c.gridy = gy;
        subKeysPanel = new JPanel();
        subKeysPanel.setLayout(new BoxLayout(subKeysPanel, BoxLayout.Y_AXIS));
        subKeysPanel.setBorder(BorderFactory.createTitledBorder("Subkeys"));

        JButton addSubBtn = new JButton("+ Add Subkey");
        addSubBtn.addActionListener(e -> addSubKeyRow());

        JPanel subKeysWrapper = new JPanel(new BorderLayout());
        subKeysWrapper.add(subKeysPanel, BorderLayout.NORTH);
        subKeysWrapper.add(addSubBtn, BorderLayout.SOUTH);
        configPanel.add(subKeysWrapper, c);
        gy++;

        c.gridy = gy; c.gridwidth = 1; c.weighty = 0;
        configPanel.add(Box.createVerticalStrut(10), c);

        JPanel scrollConfig = new JPanel(new BorderLayout());
        scrollConfig.add(configPanel, BorderLayout.NORTH);

        JPanel resultPanel = new JPanel(new BorderLayout(5, 5));
        resultPanel.setBorder(BorderFactory.createTitledBorder("Generated Key"));

        treePanel = new KeyTreePanel("", false, false);
        treePanel.setLoadButtonVisible(false);
        treePanel.setSourceLabelVisible(false);
        treePanel.setUserSelectionAllowed(false);
        treePanel.setAutoSelectEnabled(false);
        resultPanel.add(treePanel, BorderLayout.CENTER);

        JPanel savePanel = new JPanel(new FlowLayout(FlowLayout.LEFT, 10, 5));
        generateBtn = new JButton("Generate") {
            @Override
            protected void paintComponent(Graphics g) {
                Graphics2D g2 = (Graphics2D) g.create();
                GradientPaint gp = new GradientPaint(
                        0, 0, Color.decode("#FFD700"), 0, getHeight(), Color.decode("#DAA520"));
                g2.setPaint(gp);
                g2.fillRect(0, 0, getWidth(), getHeight());
                g2.dispose();
                super.paintComponent(g);
            }
        };
        generateBtn.setContentAreaFilled(false);
        generateBtn.setOpaque(false);
        generateBtn.setForeground(new Color(0x302681));
        generateBtn.addActionListener(e -> onGenerate());
        savePubBtn = new JButton("Save Public Key");
        savePubBtn.setEnabled(false);
        savePubBtn.addActionListener(e -> onSavePublic());
        savePrivBtn = new JButton("Save Private Key");
        savePrivBtn.setEnabled(false);
        savePrivBtn.addActionListener(e -> onSavePrivate());
        savePanel.add(generateBtn);
        savePanel.add(savePubBtn);
        savePanel.add(savePrivBtn);
        resultPanel.add(savePanel, BorderLayout.SOUTH);

        JSplitPane splitPane = new JSplitPane(JSplitPane.VERTICAL_SPLIT,
                new JScrollPane(scrollConfig), resultPanel);
        splitPane.setResizeWeight(0.4);
        add(splitPane, BorderLayout.CENTER);

        addSubKeyRow();

        if (options.pqc || options.pqcHigh) {
            applyPqcPreset();
        } else if (options.pqcEncSubkey) {
            applyKemSubkeyPreset();
        }
    }

    private boolean v6Selected() {
        return v6CheckBox != null && v6CheckBox.isSelected();
    }

    private String[] masterAlgos() {
        List<String> list = new ArrayList<>(java.util.Arrays.asList(
                filterCurve448(MASTER_ALGOS, curve448Enabled)));
        if (v6Selected()) {
            list.remove("RSA 2048"); // RFC 9580: v6 RSA keys must be >= 3072 bits
            list.addAll(java.util.Arrays.asList(PQC_SIGN_ALGOS));
        }
        return list.toArray(new String[0]);
    }

    private String[] subAlgos() {
        List<String> list = new ArrayList<>(java.util.Arrays.asList(
                filterCurve448(SUBKEY_ALGOS, curve448Enabled)));
        // ML-KEM-768+X25519 is also allowed on a v4 key (RFC 9980 sec. 4).
        list.add(KEM_768);
        if (v6Selected()) {
            list.remove("RSA 2048"); // RFC 9580: v6 RSA keys must be >= 3072 bits
            list.addAll(java.util.Arrays.asList(PQC_SIGN_ALGOS));
            list.add(KEM_1024);
        }
        return list.toArray(new String[0]);
    }

    private void refreshAlgoCombos() {
        if (v6Warning != null) v6Warning.setVisible(v6Selected());
        Object masterSel = masterAlgoCombo.getSelectedItem();
        masterAlgoCombo.setModel(new DefaultComboBoxModel<>(masterAlgos()));
        if (masterSel != null) masterAlgoCombo.setSelectedItem(masterSel);
        if (masterAlgoCombo.getSelectedIndex() < 0) masterAlgoCombo.setSelectedIndex(0);
        for (SubKeyRow row : subKeyRows) row.resetAlgos();
        updateMasterCheckboxes();
        for (SubKeyRow row : subKeyRows) updateSubkeyCheckboxes(row);
    }

    private void applyPqcPreset() {
        boolean high = options.pqcHigh;
        String dsa = high ? "ML-DSA-87+Ed448" : "ML-DSA-65+Ed25519";
        String kem = high ? KEM_1024 : KEM_768;
        masterAlgoCombo.setSelectedItem(dsa);
        subKeysPanel.removeAll();
        subKeyRows.clear();
        addSubKeyRow();
        subKeyRows.get(0).setAlgo(dsa);
        addSubKeyRow();
        subKeyRows.get(1).setAlgo(kem);
        subKeysPanel.revalidate();
        subKeysPanel.repaint();
    }

    private void applyKemSubkeyPreset() {
        subKeysPanel.removeAll();
        subKeyRows.clear();
        addSubKeyRow();
        subKeyRows.get(0).setAlgo(KEM_768);
        subKeysPanel.revalidate();
        subKeysPanel.repaint();
    }

    private static String[] filterCurve448(String[] algos, boolean curve448Enabled) {
        if (curve448Enabled) {
            return algos.clone();
        }
        List<String> list = new ArrayList<>(algos.length);
        for (String a : algos) {
            if (!a.equals("Ed448") && !a.equals("X448")) {
                list.add(a);
            }
        }
        return list.toArray(new String[0]);
    }

    private void addSubKeyRow() {
        SubKeyRow row = new SubKeyRow();
        subKeyRows.add(row);
        subKeysPanel.add(row.panel);
        subKeysPanel.revalidate();
        subKeysPanel.repaint();
        refreshSubkeyUpButtons();
    }

    private void moveSubKeyUp(SubKeyRow row) {
        int idx = subKeyRows.indexOf(row);
        if (idx <= 0) return;
        Collections.swap(subKeyRows, idx, idx - 1);
        subKeysPanel.removeAll();
        for (SubKeyRow r : subKeyRows) subKeysPanel.add(r.panel);
        subKeysPanel.revalidate();
        subKeysPanel.repaint();
        refreshSubkeyUpButtons();
    }

    private void refreshSubkeyUpButtons() {
        for (int i = 0; i < subKeyRows.size(); i++) {
            subKeyRows.get(i).upBtn.setEnabled(i > 0);
        }
    }

    private void addUserIDRow() {
        UserIDRow row = new UserIDRow();
        uidRows.add(row);
        extraUidsPanel.add(row.panel);
        extraUidsPanel.revalidate();
        extraUidsPanel.repaint();
    }

    private void onGenerate() {
        List<String> userIds = new ArrayList<>();
        String primaryUserId = userIdField.getText().trim();
        if (!primaryUserId.isEmpty()) userIds.add(primaryUserId);
        for (UserIDRow row : uidRows) {
            String uid = row.field.getText().trim();
            if (!uid.isEmpty()) userIds.add(uid);
        }
        if (userIds.isEmpty()) {
            JOptionPane.showMessageDialog(this, "Enter a User ID.",
                    "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }

        KeyConfig config = new KeyConfig();
        config.setUserIds(userIds);
        config.setMasterKey(buildMasterSpec());
        config.getSubKeys().addAll(buildSubSpecs());
        config.setKeyVersion(v6Selected() ? 6 : 4);

        KeyConfig.KeySpec master = config.getMasterKey();
        if (!master.isCanCertify() && !master.isCanSign() && !master.isCanEncrypt()) {
            JOptionPane.showMessageDialog(this, "No operations selected for the master key.\nSelect at least Certify, Sign or Encrypt.",
                    "Error", JOptionPane.ERROR_MESSAGE);
            return;
        }
        for (int i = 0; i < config.getSubKeys().size(); i++) {
            KeyConfig.KeySpec sub = config.getSubKeys().get(i);
            if (!sub.isCanSign() && !sub.isCanEncrypt()) {
                JOptionPane.showMessageDialog(this, "Subkey " + (i + 1) + " has no operations.\nSelect at least Sign or Encrypt.",
                        "Error", JOptionPane.ERROR_MESSAGE);
                return;
            }
        }

        try {
            generatedKey = KeyGeneratorService.generate(config);
            List<PGPKeyInfo> keyInfos = KeyringLoader.extractKeyInfos(generatedKey.getPublicKeyRing());
            treePanel.setKeys(keyInfos);
            treePanel.expandAllNodes();
            savePubBtn.setEnabled(true);
            savePrivBtn.setEnabled(true);
            JOptionPane.showMessageDialog(this, "Key generated successfully.",
                    "OK", JOptionPane.INFORMATION_MESSAGE);
        } catch (Exception ex) {
            UIUtils.showError(this, "Error during generation:\n" + ex.getMessage(), ex);
        }
    }

    private KeyConfig.KeySpec buildMasterSpec() {
        String sel = (String) masterAlgoCombo.getSelectedItem();
        KeyConfig.KeySpec spec = parseSpec(sel, true);
        spec.setExpirationSeconds(parseExpiration((String) masterExpCombo.getSelectedItem()));
        spec.setCanCertify(masterCertifyCb.isSelected());
        spec.setCanSign(masterSignCb.isSelected());
        spec.setCanEncrypt(masterEncryptCb.isSelected());
        return spec;
    }

    private List<KeyConfig.KeySpec> buildSubSpecs() {
        List<KeyConfig.KeySpec> specs = new ArrayList<>();
        for (SubKeyRow row : subKeyRows) {
            String sel = (String) row.algoCombo.getSelectedItem();
            KeyConfig.KeySpec spec = parseSpec(sel, false);
            spec.setExpirationSeconds(parseExpiration((String) row.expCombo.getSelectedItem()));
            spec.setCanSign(row.signCb.isSelected());
            spec.setCanEncrypt(row.encryptCb.isSelected());
            spec.setCanAuthenticate(row.authCb.isSelected());
            // For EC secp* subkeys, choose ECDSA or ECDH based on checkboxes
            if (sel != null && sel.startsWith("EC")) {
                if ((spec.isCanSign() || spec.isCanAuthenticate()) && !spec.isCanEncrypt())
                    spec.setAlgorithm(KeyConfig.KeySpec.Algorithm.ECDSA);
                else
                    spec.setAlgorithm(KeyConfig.KeySpec.Algorithm.ECDH);
            }
            specs.add(spec);
        }
        return specs;
    }

    private String suggestedFileName(String extension) {
        String raw = userIdField.getText().trim();
        String name = raw;
        int at = raw.indexOf('<');
        int close = raw.lastIndexOf('>');
        if (at >= 0 && close > at) {
            name = raw.substring(at + 1, close).trim();
        }
        name = name.replaceAll("[\\\\/:*?\"<>|]", "_");
        if (name.isEmpty()) name = "key";
        return name + extension;
    }

    private KeyConfig.KeySpec parseSpec(String selection, boolean isMaster) {
        KeyConfig.KeySpec spec = new KeyConfig.KeySpec();
        if (selection.startsWith("RSA")) {
            spec.setAlgorithm(KeyConfig.KeySpec.Algorithm.RSA);
            spec.setRsaSize(Integer.parseInt(selection.split(" ")[1]));
        } else if (selection.startsWith("EC")) {
            String curve = selection.split(" ", 2)[1];
            spec.setAlgorithm(isMaster ? KeyConfig.KeySpec.Algorithm.ECDSA : KeyConfig.KeySpec.Algorithm.ECDH);
            spec.setEcCurve(curve);
        } else if (selection.equals("Ed25519")) {
            spec.setAlgorithm(KeyConfig.KeySpec.Algorithm.EDDSA);
        } else if (selection.equals("Ed448")) {
            spec.setAlgorithm(KeyConfig.KeySpec.Algorithm.ED448);
        } else if (selection.equals("X25519")) {
            spec.setAlgorithm(KeyConfig.KeySpec.Algorithm.XDH);
        } else if (selection.equals("X448")) {
            spec.setAlgorithm(KeyConfig.KeySpec.Algorithm.X448);
        } else if (selection.equals("ML-DSA-65+Ed25519")) {
            spec.setAlgorithm(KeyConfig.KeySpec.Algorithm.MLDSA65_ED25519);
        } else if (selection.equals("ML-DSA-87+Ed448")) {
            spec.setAlgorithm(KeyConfig.KeySpec.Algorithm.MLDSA87_ED448);
        } else if (selection.equals("SLH-DSA-SHAKE-128s")) {
            spec.setAlgorithm(KeyConfig.KeySpec.Algorithm.SLHDSA_SHAKE_128S);
        } else if (selection.equals("SLH-DSA-SHAKE-128f")) {
            spec.setAlgorithm(KeyConfig.KeySpec.Algorithm.SLHDSA_SHAKE_128F);
        } else if (selection.equals("SLH-DSA-SHAKE-256s")) {
            spec.setAlgorithm(KeyConfig.KeySpec.Algorithm.SLHDSA_SHAKE_256S);
        } else if (selection.equals(KEM_768)) {
            spec.setAlgorithm(KeyConfig.KeySpec.Algorithm.MLKEM768_X25519);
        } else if (selection.equals(KEM_1024)) {
            spec.setAlgorithm(KeyConfig.KeySpec.Algorithm.MLKEM1024_X448);
        }
        return spec;
    }

    private static String[] expirationOptions() {
        return new String[]{"Never", "1 month", "3 months", "6 months", "1 year", "2 years", "5 years", "10 years"};
    }

    private static long parseExpiration(String text) {
        switch (text) {
            case "1 month": return 30L * 86400;
            case "3 months": return 90L * 86400;
            case "6 months": return 180L * 86400;
            case "1 year": return 365L * 86400;
            case "2 years": return 2L * 365 * 86400;
            case "5 years": return 5L * 365 * 86400;
            case "10 years": return 10L * 365 * 86400;
            default: return 0;
        }
    }

    private void updateMasterCheckboxes() {
        String sel = (String) masterAlgoCombo.getSelectedItem();
        boolean canEncrypt = sel != null && sel.startsWith("RSA");
        masterEncryptCb.setEnabled(canEncrypt);
        if (!canEncrypt) masterEncryptCb.setSelected(false);
    }

    private void updateSubkeyCheckboxes(SubKeyRow row) {
        String sel = (String) row.algoCombo.getSelectedItem();
        if (sel == null) return;
        boolean pqcSign = isPqcSigningName(sel);
        boolean pqcKem = KEM_768.equals(sel) || KEM_1024.equals(sel);
        if (sel.startsWith("RSA") || sel.startsWith("EC")) {
            row.syncing = true;
            row.signCb.setEnabled(true);
            row.signCb.setSelected(row.savedSign);
            row.encryptCb.setEnabled(true);
            row.encryptCb.setSelected(row.savedEncrypt);
            row.authCb.setEnabled(true);
            row.authCb.setSelected(row.savedAuth);
            row.syncing = false;
        } else if (sel.equals("Ed25519") || sel.equals("Ed448")) {
            row.signCb.setEnabled(true);
            row.signCb.setSelected(true);
            row.encryptCb.setEnabled(false);
            row.encryptCb.setSelected(false);
            row.authCb.setEnabled(true);
            row.authCb.setSelected(row.savedAuth);
        } else if (pqcSign) {
            row.signCb.setEnabled(true);
            row.signCb.setSelected(true);
            row.encryptCb.setEnabled(false);
            row.encryptCb.setSelected(false);
            row.authCb.setEnabled(false);
            row.authCb.setSelected(false);
        } else if (pqcKem) {
            row.signCb.setEnabled(false);
            row.signCb.setSelected(false);
            row.encryptCb.setEnabled(true);
            row.encryptCb.setSelected(true);
            row.authCb.setEnabled(false);
            row.authCb.setSelected(false);
        } else {
            row.signCb.setEnabled(false);
            row.signCb.setSelected(false);
            row.encryptCb.setEnabled(true);
            row.encryptCb.setSelected(true);
            row.authCb.setEnabled(false);
            row.authCb.setSelected(false);
        }
    }

    private static boolean isPqcSigningName(String name) {
        return name.equals("ML-DSA-65+Ed25519")
                || name.equals("ML-DSA-87+Ed448")
                || name.startsWith("SLH-DSA-SHAKE-");
    }

    private void onSavePublic() {
        if (generatedKey == null) return;
        JFileChooser fc = new JFileChooser();
        fc.setSelectedFile(new File(suggestedFileName(".pkr")));
        if (fc.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
            File file = fc.getSelectedFile();
            try (ArmoredOutputStream out = new ArmoredOutputStream(new FileOutputStream(file))) {
                PGPPublicKeyRing pubRing = generatedKey.getPublicKeyRing();
                pubRing.encode(out);
                JOptionPane.showMessageDialog(this, "Public key saved:\n" + file.getAbsolutePath(),
                        "OK", JOptionPane.INFORMATION_MESSAGE);
            } catch (Exception ex) {
                UIUtils.showError(this, "Error during save:\n" + ex.getMessage(), ex);
            }
        }
    }

    private void onSavePrivate() {
        if (generatedKey == null) return;

        PasswordDialog pwdDlg = new PasswordDialog(
                (Frame) SwingUtilities.getWindowAncestor(this),
                "generated private key",
                PasswordDialog.Mode.CREATE,
                "Create password for private key");
        pwdDlg.setVisible(true);
        if (pwdDlg.getPassword() == null) return;

        PGPSecretKeyRing secRing;
        if (pwdDlg.isProtectSelected()) {
            try {
                secRing = KeyGeneratorService.reEncrypt(generatedKey.getSecretKeyRing(), pwdDlg.getPassword());
            } catch (Exception ex) {
                UIUtils.showError(this, "Error during key encryption:\n" + ex.getMessage(), ex);
                return;
            }
        } else {
            secRing = generatedKey.getSecretKeyRing();
        }

        try {
            JFileChooser fc = new JFileChooser();
            fc.setSelectedFile(new File(suggestedFileName(".skr")));
            if (fc.showSaveDialog(this) == JFileChooser.APPROVE_OPTION) {
                File file = fc.getSelectedFile();
                try (ArmoredOutputStream out = new ArmoredOutputStream(new FileOutputStream(file))) {
                    secRing.encode(out);
                }
                JOptionPane.showMessageDialog(this, "Private key saved:\n" + file.getAbsolutePath(),
                        "OK", JOptionPane.INFORMATION_MESSAGE);
            }
        } catch (Exception ex) {
            UIUtils.showError(this, "Error during save:\n" + ex.getMessage(), ex);
        }
    }

    private class UserIDRow {
        final JPanel panel;
        final JTextField field;

        UserIDRow() {
            panel = new JPanel(new BorderLayout(5, 2));
            field = new JTextField(40);
            JButton removeBtn = new JButton("X Remove");
            removeBtn.addActionListener(e -> {
                uidRows.remove(this);
                extraUidsPanel.remove(panel);
                extraUidsPanel.revalidate();
                extraUidsPanel.repaint();
            });
            JPanel buttons = new JPanel(new FlowLayout(FlowLayout.LEFT, 2, 0));
            JButton upBtn = new JButton(upArrowIcon());
            upBtn.setToolTipText("Move up");
            upBtn.addActionListener(e -> {
                int idx = uidRows.indexOf(this);
                JTextField above = idx > 0 ? uidRows.get(idx - 1).field : userIdField;
                String tmp = field.getText();
                field.setText(above.getText());
                above.setText(tmp);
            });
            buttons.add(upBtn);
            buttons.add(removeBtn);
            panel.add(field, BorderLayout.CENTER);
            panel.add(buttons, BorderLayout.EAST);
        }
    }

    private static Icon upArrowIcon() {
        Icon icon = UIManager.getIcon("Table.ascendingSortIcon");
        return icon != null ? icon : new ArrowUpIcon();
    }

    private static class ArrowUpIcon implements Icon {
        @Override
        public void paintIcon(Component c, Graphics g, int x, int y) {
            Graphics2D g2 = (Graphics2D) g.create();
            int w = getIconWidth();
            g2.setColor(c.isEnabled() ? UIManager.getColor("controlText") : UIManager.getColor("textInactiveText"));
            g2.fillPolygon(new int[]{x + w / 2, x, x + w}, new int[]{y, y + w - 1, y + w - 1}, 3);
            g2.dispose();
        }

        @Override
        public int getIconWidth() {
            return 8;
        }

        @Override
        public int getIconHeight() {
            return 8;
        }
    }

    private class SubKeyRow {
        final JPanel panel;
        final JComboBox<String> algoCombo;
        final JComboBox<String> expCombo;
        final JCheckBox signCb;
        final JCheckBox encryptCb;
        final JCheckBox authCb;
        final JButton upBtn;
        private boolean savedSign = true;
        private boolean savedEncrypt = true;
        private boolean savedAuth = false;
        boolean syncing;

        SubKeyRow() {
            panel = new JPanel(new FlowLayout(FlowLayout.LEFT, 5, 2));
            algoCombo = new JComboBox<>(subAlgos());
            expCombo = new JComboBox<>(expirationOptions());
            signCb = new JCheckBox("Sign", true);
            encryptCb = new JCheckBox("Encrypt", true);
            authCb = new JCheckBox("Auth", false);
            java.awt.event.ItemListener checkboxSaver = e -> {
                if (syncing) return;
                if (e.getStateChange() == java.awt.event.ItemEvent.SELECTED
                        || e.getStateChange() == java.awt.event.ItemEvent.DESELECTED) {
                    String sel = (String) algoCombo.getSelectedItem();
                    if (sel != null && (sel.startsWith("RSA") || sel.startsWith("EC"))) {
                        savedSign = signCb.isSelected();
                        savedEncrypt = encryptCb.isSelected();
                        savedAuth = authCb.isSelected();
                    }
                }
            };
            signCb.addItemListener(checkboxSaver);
            encryptCb.addItemListener(checkboxSaver);
            authCb.addItemListener(checkboxSaver);
            algoCombo.addActionListener(e -> updateSubkeyCheckboxes(this));
            JButton upBtn = new JButton(upArrowIcon());
            upBtn.setToolTipText("Move up");
            upBtn.addActionListener(e -> moveSubKeyUp(this));
            JButton removeBtn = new JButton("X Remove");
            removeBtn.addActionListener(e -> {
                subKeyRows.remove(this);
                subKeysPanel.remove(panel);
                subKeysPanel.revalidate();
                subKeysPanel.repaint();
                refreshSubkeyUpButtons();
            });
            this.upBtn = upBtn;
            panel.add(new JLabel("Type:"));
            panel.add(algoCombo);
            panel.add(new JLabel("Expiry:"));
            panel.add(expCombo);
            panel.add(signCb);
            panel.add(encryptCb);
            panel.add(authCb);
            panel.add(upBtn);
            panel.add(removeBtn);
            updateSubkeyCheckboxes(this);
        }

        void setAlgo(String name) {
            algoCombo.setSelectedItem(name);
            updateSubkeyCheckboxes(this);
        }

        void resetAlgos() {
            Object sel = algoCombo.getSelectedItem();
            algoCombo.setModel(new DefaultComboBoxModel<>(subAlgos()));
            if (sel != null) algoCombo.setSelectedItem(sel);
            if (algoCombo.getSelectedIndex() < 0) algoCombo.setSelectedIndex(0);
        }
    }
}
