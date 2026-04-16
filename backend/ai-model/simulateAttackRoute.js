/**
 * Simulate Attack Route for SIEM Dashboard
 * 
 * This route allows the frontend to trigger simulated attacks
 * for demo purposes. Logs are generated, scored by the AI model,
 * and saved to MongoDB.
 * 
 * Setup:
 *   1. Start the Python scoring service: python scoring_service.py
 *   2. Add this route to your Express app
 *   3. Call POST /api/simulate-attack from frontend
 */

const express = require('express');
const axios = require('axios');
const { generateFakeLog, generateMultipleLogs, ATTACK_TYPES } = require('./fakeLogGenerator');

const router = express.Router();

// Python scoring service URL
const SCORING_SERVICE_URL = process.env.SCORING_SERVICE_URL || 'http://localhost:5001';

/**
 * POST /api/simulate-attack
 * 
 * Body: { "type": "brute_force", "count": 5 }
 * Valid types: all, brute_force, port_scan, data_exfil, impossible_travel, beaconing, after_hours
 * Count is optional (defaults to 3-5 random)
 * 
 * Response: Array of incidents that were created
 */
router.post('/simulate-attack', async (req, res) => {
  try {
    const { type, count } = req.body;
    
    // Validate attack type (allow 'all' for random mix)
    if (!type || (type !== 'all' && !ATTACK_TYPES[type])) {
      return res.status(400).json({
        success: false,
        error: 'Invalid attack type',
        validTypes: ['all', ...Object.keys(ATTACK_TYPES)]
      });
    }
    
    // 1. Generate multiple fake logs
    const fakeLogs = generateMultipleLogs(type, count);
    
    // 2. Score each log using Python service
    const incidents = [];
    
    for (const log of fakeLogs) {
      let scoreResult;
      try {
        const response = await axios.post(`${SCORING_SERVICE_URL}/score`, {
          failed_login_count_1min: log.failed_login_count_1min,
          bytes_out_sum_10min: log.bytes_out_sum_10min,
          connection_count_1min: log.connection_count_1min,
          travel_speed_mph: log.travel_speed_mph,
          hour_of_day: log.hour_of_day,
          is_weekend: log.is_weekend,
          privilege: log.privilege,
          dest_ip: log.dest_ip,
          label: log.label,
          threat_flags: log.threat_flags
        });
        scoreResult = response.data;
      } catch (err) {
        console.error('Scoring service error:', err.message);
        return res.status(503).json({
          success: false,
          error: 'Scoring service unavailable. Make sure scoring_service.py is running.'
        });
      }
      
      // 3. Build complete incident object
      const incident = {
        // Original log data
        ...log,
        
        // AI scores from scoring service
        anomaly_prediction: scoreResult.anomaly_prediction,
        anomaly_score: scoreResult.anomaly_score,
        anomaly_score_raw: scoreResult.anomaly_score_raw,
        risk_score: scoreResult.risk_score,
        priority_score: scoreResult.priority_score,
        severity: scoreResult.severity,
        
        // Workflow fields
        status: 'new',
        assigned_to: null,
        resolution: null,
        resolution_reason: null,
        blocked_ip: null,
        notes: [],
        created_at: new Date(),
        updated_at: new Date(),
        resolved_at: null,
        resolved_by: null,
        
        // Mark as simulated
        simulated: true
      };
      
      incidents.push(incident);
    }
    
    // 4. Save to MongoDB (backend team uncomments this)
    // const db = req.app.locals.db;
    // const result = await db.collection('incidents').insertMany(incidents);
    
    // Return the incidents
    const attackLabel = type === 'all' ? 'Mixed' : ATTACK_TYPES[type].label;
    res.json({
      success: true,
      message: `Simulated ${incidents.length} ${attackLabel} incidents!`,
      count: incidents.length,
      incidents: incidents
    });
    
  } catch (error) {
    console.error('Simulate attack error:', error);
    res.status(500).json({
      success: false,
      error: 'Internal server error'
    });
  }
});

/**
 * GET /api/simulate-attack/types
 * Returns available attack types for the frontend dropdown
 */
router.get('/simulate-attack/types', (req, res) => {
  const types = [
    {
      id: 'all',
      label: 'All Attack Types',
      description: 'Random mix of all attack types',
      mitre_tactic: 'Various'
    },
    ...Object.entries(ATTACK_TYPES).map(([key, value]) => ({
      id: key,
      label: value.label,
      description: value.description,
      mitre_tactic: value.mitre.tactic
    }))
  ];
  
  res.json({
    success: true,
    types: types
  });
});

/**
 * GET /api/scoring-service/health
 * Check if the Python scoring service is running
 */
router.get('/scoring-service/health', async (req, res) => {
  try {
    const response = await axios.get(`${SCORING_SERVICE_URL}/health`, { timeout: 2000 });
    res.json({
      success: true,
      scoring_service: response.data
    });
  } catch (err) {
    res.status(503).json({
      success: false,
      error: 'Scoring service not available',
      hint: 'Run: python scoring_service.py'
    });
  }
});

/**
 * DELETE /api/simulate-attack/clear
 * Clear all simulated incidents (for demo reset)
 */
router.delete('/simulate-attack/clear', async (req, res) => {
  try {
    // Backend team uncomments this:
    // const db = req.app.locals.db;
    // const result = await db.collection('incidents').deleteMany({ simulated: true });
    // res.json({ success: true, deleted: result.deletedCount });
    
    res.json({ 
      success: true, 
      message: 'Clear endpoint ready - backend team needs to implement MongoDB delete'
    });
  } catch (error) {
    res.status(500).json({ success: false, error: 'Internal server error' });
  }
});

module.exports = router;


// ============================================
// USAGE EXAMPLE
// ============================================
/*

// Express app setup:
const express = require('express');
const simulateRoutes = require('./simulateAttackRoute');

const app = express();
app.use(express.json());
app.use('/api', simulateRoutes);

// With MongoDB:
const { MongoClient } = require('mongodb');
const client = await MongoClient.connect('mongodb://localhost:27017');
app.locals.db = client.db('siem_Dashboard');

app.listen(3000);

*/

// ============================================
// FRONTEND EXAMPLE (React)
// ============================================
/*

function SimulatePanel() {
  const [loading, setLoading] = useState(false);
  const [attackType, setAttackType] = useState('all');

  const simulate = async () => {
    setLoading(true);
    const response = await fetch('/api/simulate-attack', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ type: attackType })
    });
    const data = await response.json();
    
    if (data.success) {
      alert(`Created ${data.count} incidents!`);
      refreshDashboard();
    }
    setLoading(false);
  };

  return (
    <div className="simulate-panel">
      <select value={attackType} onChange={e => setAttackType(e.target.value)}>
        <option value="all">All Attack Types</option>
        <option value="brute_force">Brute Force</option>
        <option value="port_scan">Port Scan</option>
        <option value="data_exfil">Data Exfiltration</option>
        <option value="impossible_travel">Impossible Travel</option>
        <option value="beaconing">Beaconing (C2)</option>
        <option value="after_hours">After Hours</option>
      </select>
      <button onClick={simulate} disabled={loading}>
        {loading ? 'Simulating...' : 'Simulate Attack'}
      </button>
    </div>
  );
}

*/
