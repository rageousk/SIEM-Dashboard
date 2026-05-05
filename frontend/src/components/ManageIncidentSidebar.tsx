import { useState, useEffect } from 'react';
import { X, Tag, Loader2 } from 'lucide-react';
import type { Incident, ManageIncidentPayload } from '../services/api';

interface ManageIncidentSidebarProps {
  incident: Incident;
  initialStatus: 'resolved';
  onConfirm: (incidentId: string, payload: ManageIncidentPayload) => Promise<void>;
  onCancel: () => void;
}

const CLASSIFICATION_OPTIONS = [
  {
    group: 'True positive',
    items: [
      'Multi staged attack',
      'Malware',
      'Malicious user activity',
      'Unwanted software',
      'Phishing',
      'Compromised account',
      'Other',
    ],
  },
  {
    group: 'Informational, expected activity',
    items: [
      'Security testing',
      'Confirmed activity',
      'Line of business application',
      'Other',
    ],
  },
  {
    group: 'False positive',
    items: [
      'Not malicious',
      'Not enough data to validate',
      'Other',
    ],
  },
];

const SEVERITY_OPTIONS = ['critical', 'high', 'medium', 'low', 'informational'];
const ASSIGNEE_OPTIONS = ['Sahil', 'Aabaan', 'Tyler', 'Johnny Silverhand', 'Basma'];

export function ManageIncidentSidebar({
  incident,
  initialStatus,
  onConfirm,
  onCancel,
}: ManageIncidentSidebarProps) {
  const [incidentName, setIncidentName] = useState(
    incident.incident_name || incident.label || ''
  );
  const [severity, setSeverity] = useState(incident.severity || 'medium');
  const [tagInput, setTagInput] = useState('');
  const [tags, setTags] = useState<string[]>(incident.tags || []);
  const [assignedTo, setAssignedTo] = useState(incident.assigned_to || '');
  const [status, setStatus] = useState<string>(initialStatus);
  const [comment, setComment] = useState('');
  const [classification, setClassification] = useState('Unclassified');
  const [isSaving, setIsSaving] = useState(false);

  // Sync status when initial changes
  useEffect(() => { setStatus(initialStatus); }, [initialStatus]);

  const handleAddTag = () => {
    const t = tagInput.trim();
    if (t && !tags.includes(t)) setTags(prev => [...prev, t]);
    setTagInput('');
  };

  const handleTagKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    if (e.key === 'Enter') { e.preventDefault(); handleAddTag(); }
  };

  const handleRemoveTag = (tag: string) => setTags(prev => prev.filter(t => t !== tag));

  const handleSave = async () => {
    if (!incident._id) return;
    setIsSaving(true);
    try {
      await onConfirm(incident._id, {
        status,
        incident_name: incidentName || undefined,
        severity,
        assigned_to: assignedTo || undefined,
        tags,
        comment: comment || undefined,
        classification: classification !== 'Unclassified' ? classification : undefined,
        resolution: comment || undefined,
        resolved_by: assignedTo || 'Analyst',
      });
    } finally {
      setIsSaving(false);
    }
  };

  return (
    <div className="manage-sidebar-overlay" onClick={onCancel}>
      <div className="manage-sidebar" onClick={e => e.stopPropagation()}>
        <div className="manage-sidebar-header">
          <h2>Manage incident</h2>
          <button className="manage-sidebar-close" onClick={onCancel}>
            <X size={18} />
          </button>
        </div>

        <div className="manage-sidebar-body">
          {/* Incident name */}
          <div className="manage-field">
            <label>Incident name</label>
            <input
              className="manage-input"
              value={incidentName}
              onChange={e => setIncidentName(e.target.value)}
              placeholder="Incident name"
            />
          </div>

          {/* Severity */}
          <div className="manage-field">
            <label>Severity</label>
            <select
              className="manage-select"
              value={severity}
              onChange={e => setSeverity(e.target.value)}
            >
              {SEVERITY_OPTIONS.map(s => (
                <option key={s} value={s}>
                  {s.charAt(0).toUpperCase() + s.slice(1)}
                </option>
              ))}
            </select>
          </div>

          {/* Incident tags */}
          <div className="manage-field">
            <label>Incident tags</label>
            <div className="manage-tags-input-row">
              <input
                className="manage-input"
                value={tagInput}
                onChange={e => setTagInput(e.target.value)}
                onKeyDown={handleTagKeyDown}
                placeholder="Type a tag and press Enter"
              />
              <button className="manage-tag-add-btn" onClick={handleAddTag} type="button">
                <Tag size={14} />
              </button>
            </div>
            {tags.length > 0 && (
              <div className="manage-tags-list">
                {tags.map(tag => (
                  <span key={tag} className="manage-tag">
                    {tag}
                    <button onClick={() => handleRemoveTag(tag)} type="button">
                      <X size={10} />
                    </button>
                  </span>
                ))}
              </div>
            )}
          </div>

          {/* Assign to — locked to the analyst who was assigned when resolution was triggered */}
          <div className="manage-field">
            <label>Assign to <span className="manage-field-locked-badge">locked</span></label>
            <select
              className="manage-select manage-select-locked"
              value={assignedTo}
              disabled
            >
              <option value="">Unassigned</option>
              {ASSIGNEE_OPTIONS.map(a => (
                <option key={a} value={a}>{a}</option>
              ))}
            </select>
          </div>

          {/* Status */}
          <div className="manage-field">
            <label>Status</label>
            <select
              className="manage-select"
              value={status}
              onChange={e => setStatus(e.target.value)}
            >
              <option value="new">New</option>
              <option value="active">Active</option>
              <option value="resolved">Resolved</option>
              {/* Closed is AI_SIEM_PROXY only — not available to human analysts */}
            </select>
          </div>

          {/* Comment — shown when resolved or closed */}
          {(status === 'resolved' || status === 'closed') && (
            <div className="manage-field">
              <label>
                {status === 'resolved'
                  ? 'Explain why you resolved this incident'
                  : 'Closing notes'}
              </label>
              <textarea
                className="manage-textarea"
                value={comment}
                onChange={e => setComment(e.target.value)}
                placeholder={
                  status === 'resolved'
                    ? 'Explain why you resolved this incident'
                    : 'Add closing notes...'
                }
                rows={4}
              />
            </div>
          )}

          {/* Classification */}
          <div className="manage-field">
            <label>Classification</label>
            <select
              className="manage-select"
              value={classification}
              onChange={e => setClassification(e.target.value)}
            >
              <option value="Unclassified">Unclassified</option>
              {CLASSIFICATION_OPTIONS.map(group => (
                <optgroup key={group.group} label={group.group}>
                  {group.items.map(item => (
                    <option key={item} value={`${group.group} - ${item}`}>
                      {item}
                    </option>
                  ))}
                </optgroup>
              ))}
            </select>
          </div>
        </div>

        <div className="manage-sidebar-footer">
          <button className="manage-btn-cancel" onClick={onCancel} disabled={isSaving}>
            Cancel
          </button>
          <button className="manage-btn-save" onClick={handleSave} disabled={isSaving}>
            {isSaving ? (
              <><Loader2 size={14} className="loading-spinner" /> Saving...</>
            ) : (
              'Save'
            )}
          </button>
        </div>
      </div>
    </div>
  );
}
