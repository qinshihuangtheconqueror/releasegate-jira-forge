import React, { useEffect, useState } from 'react';
import { invoke } from '@forge/bridge';
import ForgeReconciler, {
  Button,
  CodeBlock,
  Heading,
  Lozenge,
  SectionMessage,
  Stack,
  Text,
  useProductContext,
} from '@forge/react';

const IssueAuditPanel = () => {
  const context = useProductContext();
  const issueKey = context?.extension?.issue?.key;
  const [panelData, setPanelData] = useState(null);
  const [exportedText, setExportedText] = useState('');
  const [error, setError] = useState('');

  useEffect(() => {
    if (!issueKey) {
      return;
    }
    invoke('getIssueAuditPanel', { issueKey })
      .then(setPanelData)
      .catch((err) => setError(err?.message || 'Failed to load ReleaseGate audit trail.'));
  }, [issueKey]);

  const handleExport = async (format) => {
    if (!issueKey) {
      return;
    }
    try {
      const res = await invoke('exportIssueAudit', { issueKey, format });
      setExportedText(res.content || '');
    } catch (err) {
      setError(err?.message || 'Export failed.');
    }
  };

  if (error) {
    return (
      <SectionMessage appearance="error" title="ReleaseGate Audit Error">
        <Text>{error}</Text>
      </SectionMessage>
    );
  }

  if (!panelData) {
    return <Text>Loading ReleaseGate tamper-evident audit chain...</Text>;
  }

  const { summary, entries } = panelData;

  return (
    <Stack space="space.150">
      <Heading size="small">ReleaseGate SOC2 Audit Chain ({issueKey})</Heading>
      <Lozenge appearance={summary.chainValid ? 'success' : 'removed'}>
        {summary.chainValid ? 'SHA-256 Chain Verified' : 'CHAIN TAMPER DETECTED'}
      </Lozenge>
      <Text>
        Evaluations: {summary.totalEvaluations} | Allowed: {summary.allowCount} | Blocked:{' '}
        {summary.blockCount}
      </Text>
      {entries.slice(-5).map((entry) => (
        <Stack key={entry.entryHash} space="space.050">
          <Text>
            #{entry.seq} [{entry.decision}] {entry.transition} at {entry.timestamp}
          </Text>
          <Lozenge appearance={entry.decision === 'ALLOW' ? 'success' : 'removed'}>
            {entry.entryHash.slice(0, 16)}...
          </Lozenge>
        </Stack>
      ))}
      <Stack space="space.100">
        <Button onClick={() => handleExport('csv')}>Export SOC2 CSV</Button>
        <Button onClick={() => handleExport('json')}>Export SOC2 JSON</Button>
      </Stack>
      {exportedText ? <CodeBlock language="text" text={exportedText} shouldWrapLongLines /> : null}
    </Stack>
  );
};

ForgeReconciler.render(
  <React.StrictMode>
    <IssueAuditPanel />
  </React.StrictMode>,
);
