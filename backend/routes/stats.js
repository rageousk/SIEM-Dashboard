const express = require("express")
const router = express.Router()

// GET /api/stats/dashboard - summary stats
router.get("/dashboard", async (req, res) => {
  try {
    const db = req.app.locals.db

    const total_incidents = await db.collection("incidents").countDocuments()
    const by_severity = await db.collection("incidents").aggregate([
      { $group: { _id: "$severity", count: { $sum: 1 } } }
    ]).toArray()

    const by_status = await db.collection("incidents").aggregate([
      { $group: { _id: "$status", count: { $sum: 1 } } }
    ]).toArray()

    const by_attack_type = await db.collection("incidents").aggregate([
      { $group: { _id: "$label", count: { $sum: 1 } } }
    ]).toArray()

    const blocked_ips_count = await db.collection("threat_intel").countDocuments({ status: "Blocked" })
    const recent_24h = await db.collection("incidents").countDocuments({ timestamp: { $gte: new Date(Date.now() - 24*60*60*1000) } })

    res.json({
      success: true,
      data: {
        total_incidents,
        by_severity: Object.fromEntries(by_severity.map(i => [i._id, i.count])),
        by_status: Object.fromEntries(by_status.map(i => [i._id, i.count])),
        by_attack_type: Object.fromEntries(by_attack_type.map(i => [i._id, i.count])),
        blocked_ips_count,
        recent_24h
      }
    })
  } catch (err) {
    console.error(err)
    res.status(500).json({ success: false, error: err.message })
  }
})

module.exports = router