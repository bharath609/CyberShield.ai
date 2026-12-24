export const WORKFLOW_CHANGED_EVENT = 'cybershield:workflow-changed'

/** Ask the shell (nav badge, onboarding checklist) to refetch workflow status. */
export function notifyWorkflowChanged() {
  window.dispatchEvent(new Event(WORKFLOW_CHANGED_EVENT))
}
