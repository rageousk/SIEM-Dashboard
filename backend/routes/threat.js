const express = require("express")
const router = express.Router()
const { ObjectId } = require("mongodb")

// GET /api/threat/:ip - lookup IP
router.get("/:ip", async (req, res) => {
  try {
    const db = req.app.locals.db
    const ip = req.params.ip

    const threat = await db.collection("threat_intel").findOne({ _id: ip })
    if (!threat) return res.status(404).json({ success: false, message: "IP not found" })

    res.json({ success: true, data: threat })
  } catch (err) {
    console.error(err)
    res.status(500).json({ success: false, error: err.message })
  }
})

// PUT /api/threat/:ip/block - block IP
router.put("/:ip/block", async (req, res) => {
  try {
    const db = req.app.locals.db
    const ip = req.params.ip
    const { blocked_by, blocked_reason } = req.body

    const update = {
      status: "Blocked",
      blocked_at: new Date(),
      blocked_by,
      blocked_reason
    }

    const result = await db.collection("threat_intel").findOneAndUpdate(
      { _id: ip },
      { $set: update },
      { returnDocument: "after" }
    )

    if (!result.value) return res.status(404).json({ success: false, message: "IP not found" })

    res.json({ success: true, message: "IP blocked successfully", data: result.value })
  } catch (err) {
    console.error(err)
    res.status(500).json({ success: false, error: err.message })
  }
})

module.exports = router