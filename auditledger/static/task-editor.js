(() => {
  for (const connection of document.querySelectorAll("[data-inventory-connection]")) {
    const fields = connection.querySelector("[data-winrm-fields]");
    if (!fields) continue;
    const rpc = connection.querySelector("[data-rpc-fields]");
    const combined = connection.querySelector("[data-rpc-combined-fields]");
    const account = connection.querySelector("[data-group-account]");
    const option = connection.elements.option;
    function updateFields() {
      const usingWinrm = option.value === "web-winrm";
      fields.hidden = !usingWinrm;
      const usingRpc = option.value === "web-rpc";
      rpc.hidden = !usingRpc;
      rpc.querySelector("select").disabled = !usingRpc;
      const usingCombined = option.value === "web-rpc-combined";
      combined.hidden = !usingCombined;
      combined.disabled = !usingCombined;
      if (account) {
        account.hidden = usingCombined;
        account.querySelector("select").disabled = usingCombined;
      }
      for (const input of fields.querySelectorAll("input")) {
        input.disabled = !usingWinrm;
        input.required = usingWinrm;
      }
    }
    option.addEventListener("change", updateFields);
    updateFields();
  }

  const form = document.getElementById("task-editor");
  if (!form) return;

  const {mode, platform, parallelism, scope, scope_preset: scopePreset} = form.elements;
  const profile = form.elements.assessment_profile_id;
  const auditGroup = form.querySelector("[data-audit-group]");
  const group = form.elements.inventory_group;

  scopePreset.addEventListener("change", () => {
    if (scopePreset.value) scope.value = scopePreset.value;
  });
  scope.addEventListener("input", () => { scopePreset.value = ""; });

  group?.addEventListener("change", () => {
    const suggested = group.selectedOptions[0]?.dataset.scope;
    if (suggested && !scope.value.trim() && !scopePreset.value) {
      scope.value = suggested;
    }
  });

  function showAuditGroup() {
    if (auditGroup) auditGroup.hidden = mode.value !== "managed_inventory";
  }

  if (profile) {
    profile.addEventListener("change", () => {
      const values = profile.selectedOptions[0]?.dataset;
      if (values?.mode) {
        mode.value = values.mode;
        if (platform) platform.value = values.platform;
        parallelism.value = values.parallelism;
      }
      showAuditGroup();
    });
    for (const field of [mode, platform, parallelism].filter(Boolean)) {
      field.addEventListener("change", () => { profile.value = ""; });
    }
  }
  mode.addEventListener("change", showAuditGroup);
  form.querySelector("[data-open-inventory-groups]")?.addEventListener("click", (event) => {
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    const groups = document.getElementById("task-inventory-groups");
    groups.open = true;
    groups.querySelector("summary").focus();
    groups.scrollIntoView({block: "nearest"});
  });
  showAuditGroup();
})();
