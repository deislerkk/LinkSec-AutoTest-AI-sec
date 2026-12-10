package burp;

import javax.swing.*;
import java.awt.*;
import java.util.List;

/**
 * Per-request send dialog: project, role, agent mode, and custom instruction.
 */
final class SendOptionsDialog {
    private SendOptionsDialog() {}

    static final class Result {
        final String instruction;
        final String projectId;
        final String role;
        final LinkSec_AutoTest_AIClient.AgentMode agentMode;

        Result(String instruction, String projectId, String role, LinkSec_AutoTest_AIClient.AgentMode agentMode) {
            this.instruction = instruction;
            this.projectId = projectId == null ? "" : projectId;
            this.role = role == null ? "" : role;
            this.agentMode = agentMode;
        }
    }

    private static String lastProjectId = "";
    private static String lastRole = "";
    private static LinkSec_AutoTest_AIClient.AgentMode lastAgentMode = null;

    static Result show(
            Component parent,
            LinkSec_AutoTest_AIClient client,
            LinkSec_AutoTest_AIClient.Config cfg,
            String token,
            String defaultInstruction
    ) {
        LinkSec_AutoTest_AIClient.AgentMode defaultMode = lastAgentMode != null
                ? lastAgentMode
                : LinkSec_AutoTest_AIClient.AgentMode.EINO_SINGLE;

        JPanel panel = new JPanel(new BorderLayout(0, 10));
        panel.setBorder(BorderFactory.createEmptyBorder(4, 4, 0, 4));

        JPanel selectors = new JPanel(new GridBagLayout());
        GridBagConstraints gc = new GridBagConstraints();
        gc.insets = new Insets(4, 6, 4, 6);
        gc.fill = GridBagConstraints.HORIZONTAL;
        gc.weighty = 0;

        JComboBox<LinkSec_AutoTest_AIClient.ProjectOption> projectBox = new JComboBox<>();
        projectBox.addItem(new LinkSec_AutoTest_AIClient.ProjectOption("", "加载中..."));
        projectBox.setEnabled(false);

        JComboBox<LinkSec_AutoTest_AIClient.RoleOption> roleBox = new JComboBox<>();
        roleBox.addItem(new LinkSec_AutoTest_AIClient.RoleOption("", "加载中..."));
        roleBox.setEnabled(false);

        JComboBox<LinkSec_AutoTest_AIClient.AgentMode> agentBox = new JComboBox<>(LinkSec_AutoTest_AIClient.AgentMode.values());
        agentBox.setSelectedItem(defaultMode);
        agentBox.setRenderer(new DefaultListCellRenderer() {
            @Override
            public Component getListCellRendererComponent(JList<?> list, Object value, int index, boolean isSelected, boolean cellHasFocus) {
                super.getListCellRendererComponent(list, value, index, isSelected, cellHasFocus);
                if (value instanceof LinkSec_AutoTest_AIClient.AgentMode) {
                    setText(((LinkSec_AutoTest_AIClient.AgentMode) value).displayName);
                }
                return this;
            }
        });

        // Row 0: labels — 项目 | 角色 | 对话
        gc.gridy = 0;
        gc.weightx = 1.0;

        gc.gridx = 0;
        selectors.add(new JLabel("项目"), gc);
        gc.gridx = 1;
        selectors.add(new JLabel("角色"), gc);
        gc.gridx = 2;
        selectors.add(new JLabel("对话"), gc);

        // Row 1: dropdowns
        gc.gridy = 1;

        gc.gridx = 0;
        selectors.add(projectBox, gc);
        gc.gridx = 1;
        selectors.add(roleBox, gc);
        gc.gridx = 2;
        selectors.add(agentBox, gc);

        JTextArea editor = new JTextArea(
                defaultInstruction == null || defaultInstruction.trim().isEmpty()
                        ? HttpMessageFormatter.defaultInstruction()
                        : defaultInstruction,
                7,
                70
        );
        editor.setLineWrap(true);
        editor.setWrapStyleWord(true);
        editor.setFont(new Font(Font.SANS_SERIF, Font.PLAIN, 13));

        JPanel instructionPanel = new JPanel(new BorderLayout(0, 6));
        instructionPanel.add(new JLabel("测试指令（可针对当前流量修改）："), BorderLayout.NORTH);
        instructionPanel.add(new JScrollPane(editor), BorderLayout.CENTER);

        panel.add(selectors, BorderLayout.NORTH);
        panel.add(instructionPanel, BorderLayout.CENTER);

        Thread loader = new Thread(() -> {
            try {
                List<LinkSec_AutoTest_AIClient.ProjectOption> projects = client.fetchProjects(cfg, token);
                List<LinkSec_AutoTest_AIClient.RoleOption> roles = client.fetchRoles(cfg, token);
                SwingUtilities.invokeLater(() -> populateProjects(projectBox, projects, lastProjectId));
                SwingUtilities.invokeLater(() -> populateRoles(roleBox, roles, lastRole));
            } catch (Exception ex) {
                SwingUtilities.invokeLater(() -> {
                    projectBox.removeAllItems();
                    projectBox.addItem(new LinkSec_AutoTest_AIClient.ProjectOption("", "(加载失败)"));
                    projectBox.setEnabled(true);
                    roleBox.removeAllItems();
                    roleBox.addItem(new LinkSec_AutoTest_AIClient.RoleOption("", "默认"));
                    roleBox.setEnabled(true);
                    JOptionPane.showMessageDialog(parent,
                            "加载项目/角色失败: " + ex.getMessage(),
                            "LinkSec_AutoTest_AI", JOptionPane.WARNING_MESSAGE);
                });
            }
        }, "LinkSec_AutoTest_AI-LoadCatalog");
        loader.start();

        int result = JOptionPane.showConfirmDialog(
                parent,
                panel,
                "发送到 LinkSec_AutoTest_AI",
                JOptionPane.OK_CANCEL_OPTION,
                JOptionPane.PLAIN_MESSAGE
        );
        if (result != JOptionPane.OK_OPTION) {
            return null;
        }

        LinkSec_AutoTest_AIClient.ProjectOption project = (LinkSec_AutoTest_AIClient.ProjectOption) projectBox.getSelectedItem();
        LinkSec_AutoTest_AIClient.RoleOption role = (LinkSec_AutoTest_AIClient.RoleOption) roleBox.getSelectedItem();
        LinkSec_AutoTest_AIClient.AgentMode agentMode = (LinkSec_AutoTest_AIClient.AgentMode) agentBox.getSelectedItem();
        if (agentMode == null) {
            agentMode = defaultMode;
        }

        String instruction = editor.getText();
        if (instruction == null || instruction.trim().isEmpty()) {
            instruction = HttpMessageFormatter.defaultInstruction();
        } else {
            instruction = instruction.trim();
        }

        lastProjectId = project != null ? project.id : "";
        lastRole = role != null ? role.name : "";
        lastAgentMode = agentMode;

        return new Result(instruction, lastProjectId, lastRole, agentMode);
    }

    private static void populateProjects(JComboBox<LinkSec_AutoTest_AIClient.ProjectOption> box,
                                         List<LinkSec_AutoTest_AIClient.ProjectOption> items,
                                         String selectId) {
        box.removeAllItems();
        for (LinkSec_AutoTest_AIClient.ProjectOption item : items) {
            box.addItem(item);
        }
        selectComboById(box, selectId);
        box.setEnabled(true);
    }

    private static void populateRoles(JComboBox<LinkSec_AutoTest_AIClient.RoleOption> box,
                                      List<LinkSec_AutoTest_AIClient.RoleOption> items,
                                      String selectName) {
        box.removeAllItems();
        for (LinkSec_AutoTest_AIClient.RoleOption item : items) {
            box.addItem(item);
        }
        selectComboByName(box, selectName);
        box.setEnabled(true);
    }

    private static void selectComboById(JComboBox<LinkSec_AutoTest_AIClient.ProjectOption> box, String id) {
        if (id == null) id = "";
        for (int i = 0; i < box.getItemCount(); i++) {
            LinkSec_AutoTest_AIClient.ProjectOption item = box.getItemAt(i);
            if (item != null && id.equals(item.id)) {
                box.setSelectedIndex(i);
                return;
            }
        }
        box.setSelectedIndex(0);
    }

    private static void selectComboByName(JComboBox<LinkSec_AutoTest_AIClient.RoleOption> box, String name) {
        if (name == null) name = "";
        for (int i = 0; i < box.getItemCount(); i++) {
            LinkSec_AutoTest_AIClient.RoleOption item = box.getItemAt(i);
            if (item != null && name.equals(item.name)) {
                box.setSelectedIndex(i);
                return;
            }
        }
        box.setSelectedIndex(0);
    }
}
