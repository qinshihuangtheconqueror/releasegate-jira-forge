import React, { useEffect, useState } from 'react';
import { invoke } from '@forge/bridge';
import ForgeReconciler, {
  Button,
  CodeBlock,
  Heading,
  Label,
  SectionMessage,
  Stack,
  Text,
  Textfield,
  Toggle,
} from '@forge/react';

const AdminPolicyPage = () => {
  const [policy, setPolicy] = useState(null);
  const [policyHash, setPolicyHash] = useState('');
  const [statusMessage, setStatusMessage] = useState('');
  const [exportOutput, setExportOutput] = useState('');

  useEffect(() => {
    invoke('getPolicyConfig')
      .then((res) => {
        setPolicy(res.policy);
        setPolicyHash(res.policyHash);
      })
      .catch((err) => setStatusMessage(err?.message || 'Failed to load policy.'));
  }, []);

  const handleSave = async () => {
    if (!policy) {
      return;
    }
    const res = await invoke('savePolicyConfig', { policy });
    if (res.saved) {
      setPolicy(res.policy);
      setPolicyHash(res.policyHash);
      setStatusMessage(`Saved policy (SHA-256: ${res.policyHash.slice(0, 16)}...)`);
    } else {
      setStatusMessage(`Validation error: ${(res.errors || []).join(' ')}`);
    }
  };

  const handleReset = async () => {
    const res = await invoke('resetPolicyConfig');
    if (res.reset) {
      setPolicy(res.policy);
      setPolicyHash(res.policyHash);
      setStatusMessage(`Reset policy to defaults (SHA-256: ${res.policyHash.slice(0, 16)}...)`);
    }
  };

  const handleExportAll = async (format) => {
    const res = await invoke('exportAllAudit', { format });
    setExportOutput(res.content || '');
  };

  if (!policy) {
    return <Text>Loading ReleaseGate Policy...</Text>;
  }

  return (
    <Stack space="space.200">
      <Heading size="medium">ReleaseGate Policy & SOC2 Export</Heading>
      <Text>
        Runs on Atlassian (Zero External Egress). Active Policy SHA-256: {policyHash}
      </Text>
      {statusMessage ? (
        <SectionMessage appearance="information">
          <Text>{statusMessage}</Text>
        </SectionMessage>
      ) : null}
      <Label labelFor="toggle-rollback">Require Non-Placeholder Rollback Plan</Label>
      <Toggle
        id="toggle-rollback"
        isChecked={policy.requireRollbackPlan}
        onChange={() =>
          setPolicy({ ...policy, requireRollbackPlan: !policy.requireRollbackPlan })
        }
        label="Require Non-Placeholder Rollback Plan"
      />
      <Label labelFor="rollbackMinLength">Minimum Rollback Characters</Label>
      <Textfield
        id="rollbackMinLength"
        value={String(policy.rollbackMinLength)}
        onChange={(e) =>
          setPolicy({ ...policy, rollbackMinLength: Number(e.target.value) || 30 })
        }
      />
      <Label labelFor="toggle-freeze">Enforce Weekend / Holiday Change-Freeze Windows</Label>
      <Toggle
        id="toggle-freeze"
        isChecked={policy.changeFreeze.enabled}
        onChange={() =>
          setPolicy({
            ...policy,
            changeFreeze: { ...policy.changeFreeze, enabled: !policy.changeFreeze.enabled },
          })
        }
        label="Enforce Weekend / Holiday Change-Freeze Windows"
      />
      <Label labelFor="freezeTz">Change-Freeze IANA Timezone</Label>
      <Textfield
        id="freezeTz"
        value={policy.changeFreeze.timezone}
        onChange={(e) =>
          setPolicy({
            ...policy,
            changeFreeze: { ...policy.changeFreeze, timezone: e.target.value },
          })
        }
      />
      <Label labelFor="toggle-sod">Enforce Separation of Duties (Block Assignee / Reporter Self-Approval)</Label>
      <Toggle
        id="toggle-sod"
        isChecked={policy.separationOfDuties.enabled}
        onChange={() =>
          setPolicy({
            ...policy,
            separationOfDuties: {
              ...policy.separationOfDuties,
              enabled: !policy.separationOfDuties.enabled,
            },
          })
        }
        label="Enforce Separation of Duties (Block Assignee / Reporter Self-Approval)"
      />
      <Stack space="space.100">
        <Button appearance="primary" onClick={handleSave}>
          Save ReleaseGate Policy
        </Button>
        <Button onClick={handleReset}>Reset Policy Defaults</Button>
        <Button onClick={() => handleExportAll('csv')}>Export Global SOC2 CSV</Button>
        <Button onClick={() => handleExportAll('json')}>Export Global SOC2 JSON</Button>
      </Stack>
      {exportOutput ? <CodeBlock language="text" text={exportOutput} shouldWrapLongLines /> : null}
    </Stack>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <AdminPolicyPage />
  </React.StrictMode>,
);
