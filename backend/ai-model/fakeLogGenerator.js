/**
 * Fake Log Generator for SIEM Dashboard
 * Generates realistic attack scenarios for the "Simulate Attack" feature.
 * 
 * Usage:
 *   const { generateFakeLog, ATTACK_TYPES } = require('./fakeLogGenerator');
 *   const log = generateFakeLog('brute_force');
 */

// Attack type definitions
const ATTACK_TYPES = {
  brute_force: {
    label: 'Brute Force',
    description: 'Multiple failed login attempts',
    mitre: {
      technique_id: 'T1110',
      technique_name: 'Brute Force',
      tactic: 'Credential Access',
      reference_url: 'https://attack.mitre.org/techniques/T1110/'
    }
  },
  port_scan: {
    label: 'Port Scan',
    description: 'Network reconnaissance activity',
    mitre: {
      technique_id: 'T1046',
      technique_name: 'Network Service Discovery',
      tactic: 'Discovery',
      reference_url: 'https://attack.mitre.org/techniques/T1046/'
    }
  },
  data_exfil: {
    label: 'Data Exfiltration',
    description: 'Large data transfer to external IP',
    mitre: {
      technique_id: 'T1041',
      technique_name: 'Exfiltration Over C2 Channel',
      tactic: 'Exfiltration',
      reference_url: 'https://attack.mitre.org/techniques/T1041/'
    }
  },
  impossible_travel: {
    label: 'Impossible Travel',
    description: 'Login from geographically impossible location',
    mitre: {
      technique_id: 'T1078',
      technique_name: 'Valid Accounts',
      tactic: 'Initial Access',
      reference_url: 'https://attack.mitre.org/techniques/T1078/'
    }
  },
  beaconing: {
    label: 'Beaconing',
    description: 'Command & Control communication pattern',
    mitre: {
      technique_id: 'T1071',
      technique_name: 'Application Layer Protocol',
      tactic: 'Command and Control',
      reference_url: 'https://attack.mitre.org/techniques/T1071/'
    }
  },
  after_hours: {
    label: 'After Hours',
    description: 'Suspicious activity during off-hours',
    mitre: {
      technique_id: 'T1078.001',
      technique_name: 'Valid Accounts: Default Accounts',
      tactic: 'Persistence',
      reference_url: 'https://attack.mitre.org/techniques/T1078/001/'
    }
  }
};

// Sample data for generating realistic logs
const USERS = ['john_smith', 'sarah_jones', 'mike_wilson', 'emily_davis', 'alex_brown'];
const ROLES = ['IT_Admin', 'Manager', 'Teller', 'Analyst'];
const PRIVILEGES = ['Critical', 'High', 'Medium', 'Low'];

const MALICIOUS_IPS = [
  { ip: '185.220.101.45', city: 'Moscow', country: 'Russia' },
  { ip: '103.75.190.12', city: 'Beijing', country: 'China' },
  { ip: '45.155.205.89', city: 'Tehran', country: 'Iran' },
  { ip: '91.234.99.178', city: 'Pyongyang', country: 'North Korea' },
  { ip: '77.83.247.91', city: 'Unknown', country: 'Tor Exit Node' }
];

const INTERNAL_IPS = [
  '192.168.1.101', '192.168.1.102', '192.168.1.103',
  '192.168.1.104', '192.168.1.105', '10.0.0.50', '10.0.0.51'
];

// Helper functions
function randomChoice(arr) {
  return arr[Math.floor(Math.random() * arr.length)];
}

function randomInt(min, max) {
  return Math.floor(Math.random() * (max - min + 1)) + min;
}

/**
 * Generate a fake log based on attack type
 * @param {string} attackType - One of: brute_force, port_scan, data_exfil, impossible_travel, beaconing, after_hours
 * @returns {object} Fake log with all required fields
 */
function generateFakeLog(attackType) {
  const now = new Date();
  const user = randomChoice(USERS);
  const role = randomChoice(ROLES);
  const privilege = randomChoice(PRIVILEGES);
  const sourceIp = randomChoice(INTERNAL_IPS);
  const destInfo = randomChoice(MALICIOUS_IPS);
  
  // Base log structure
  const baseLog = {
    timestamp: now.toISOString(),
    source_ip: sourceIp,
    dest_ip: destInfo.ip,
    user: user,
    role: role,
    privilege: privilege,
    
    // Default features (will be overridden based on attack type)
    failed_login_count_1min: 0,
    bytes_out_sum_10min: randomInt(100, 5000),
    connection_count_1min: randomInt(1, 3),
    travel_speed_mph: 0,
    hour_of_day: now.getHours(),
    is_weekend: now.getDay() === 0 || now.getDay() === 6,
    
    // Default flags (will be set based on attack type)
    flag_brute_force: false,
    flag_impossible_travel: false,
    flag_data_exfiltration: false,
    flag_port_scan: false,
    flag_after_hours: false,
    threat_flags: 0
  };

  // Attack-specific overrides
  switch (attackType) {
    case 'brute_force':
      baseLog.failed_login_count_1min = randomInt(20, 100);
      baseLog.flag_brute_force = true;
      baseLog.threat_flags = 1;
      break;
      
    case 'port_scan':
      baseLog.connection_count_1min = randomInt(50, 200);
      baseLog.flag_port_scan = true;
      baseLog.threat_flags = 1;
      baseLog.privilege = 'None';  // External attacker
      break;
      
    case 'data_exfil':
      baseLog.bytes_out_sum_10min = randomInt(100000000, 500000000);  // 100MB - 500MB
      baseLog.flag_data_exfiltration = true;
      baseLog.threat_flags = 1;
      break;
      
    case 'impossible_travel':
      baseLog.travel_speed_mph = randomInt(600, 2000);
      baseLog.flag_impossible_travel = true;
      baseLog.threat_flags = 1;
      break;
      
    case 'beaconing':
      // Beaconing has regular intervals, moderate traffic
      baseLog.bytes_out_sum_10min = randomInt(5000, 20000);
      baseLog.connection_count_1min = randomInt(5, 15);
      // No specific flag, detected by model pattern
      break;
      
    case 'after_hours':
      // Set time to 2-4 AM
      const afterHoursTime = new Date(now);
      afterHoursTime.setHours(randomInt(2, 4));
      baseLog.timestamp = afterHoursTime.toISOString();
      baseLog.hour_of_day = afterHoursTime.getHours();
      baseLog.flag_after_hours = true;
      baseLog.threat_flags = 1;
      break;
      
    default:
      console.warn(`Unknown attack type: ${attackType}`);
  }

  // Add MITRE data
  const attackInfo = ATTACK_TYPES[attackType];
  if (attackInfo) {
    baseLog.label = attackInfo.label;
    baseLog.mitre_technique_id = attackInfo.mitre.technique_id;
    baseLog.mitre_technique_name = attackInfo.mitre.technique_name;
    baseLog.mitre_tactic = attackInfo.mitre.tactic;
    baseLog.mitre_reference_url = attackInfo.mitre.reference_url;
  }

  return baseLog;
}

/**
 * Generate multiple fake logs for a simulation batch
 * @param {string} attackType - Attack type or 'all' for random mix
 * @param {number} count - Number of logs to generate (default 3-5)
 * @returns {array} Array of fake logs with staggered timestamps
 */
function generateMultipleLogs(attackType, count = null) {
  const actualCount = count || randomInt(3, 5);
  const logs = [];
  const now = new Date();
  
  // If 'all', pick random attack types
  const attackTypes = Object.keys(ATTACK_TYPES);
  
  for (let i = 0; i < actualCount; i++) {
    // Stagger timestamps by 1-30 seconds apart
    const staggeredTime = new Date(now.getTime() - (i * randomInt(1000, 30000)));
    
    // Pick attack type
    const type = attackType === 'all' 
      ? randomChoice(attackTypes) 
      : attackType;
    
    const log = generateFakeLog(type);
    log.timestamp = staggeredTime.toISOString();
    log.hour_of_day = staggeredTime.getHours();
    
    logs.push(log);
  }
  
  // Sort by timestamp descending (newest first)
  logs.sort((a, b) => new Date(b.timestamp) - new Date(a.timestamp));
  
  return logs;
}

module.exports = {
  generateFakeLog,
  generateMultipleLogs,
  ATTACK_TYPES,
  MALICIOUS_IPS,
  INTERNAL_IPS
};
