const express = require("express")
const router = express.Router()
const { ObjectId } = require("mongodb")

// GET /api/incidents - list with optional filters
router.get("/", async (req, res) => {
  try {
    const db = req.app.locals.db
    const { status, severity, page = 1, limit = 20 } = req.query

    const query = {}
    if (status) query.status = status
    if (severity) query.severity = severity

    const incidents = await db.collection("incidents")
      .find(query)
      .skip((page - 1) * limit)
      .limit(parseInt(limit))
      .toArray()

    const total = await db.collection("incidents").countDocuments(query)

    res.json({
      success: true,
      data: {
        incidents,
        pagination: {
          total,
          page: parseInt(page),
          limit: parseInt(limit),
          pages: Math.ceil(total / limit)
        }
      }
    })
  } catch (err) {
    console.error(err)
    res.status(500).json({ success: false, error: err.message })
  }
})

// GET /api/incidents/:id - get single incident by ObjectId
router.get("/:id", async (req, res) => {
  try {
    const db = req.app.locals.db
    const id = req.params.id

    if (!ObjectId.isValid(id)) return res.status(400).json({ success: false, message: "Invalid incident id" })

    const incident = await db.collection("incidents").findOne({ _id: new ObjectId(id) })

    if (!incident) return res.status(404).json({ success: false, message: "Incident not found" })

    res.json({ success: true, data: incident })
  } catch (err) {
    console.error(err)
    res.status(500).json({ success: false, error: err.message })
  }
})

// PUT /api/incidents/:id/status - update status
router.put("/:id/status", async (req, res) => {
  try {
    const db = req.app.locals.db
    const id = req.params.id
    const { status, assigned_to } = req.body

    if (!ObjectId.isValid(id)) return res.status(400).json({ success: false, message: "Invalid incident id" })

    const update = {
      status,
      updated_at: new Date()
    }
    if (assigned_to) update.assigned_to = assigned_to

    const result = await db.collection("incidents").findOneAndUpdate(
      { _id: new ObjectId(id) },
      { $set: update },
      { returnDocument: "after" }
    )

    res.json({ success: true, message: "Incident status updated", data: result.value })
  } catch (err) {
    console.error(err)
    res.status(500).json({ success: false, error: err.message })
  }
})

// PUT /api/incidents/:id/close - close as true/false positive
router.put("/:id/close", async (req, res) => {
  try {
    const db = req.app.locals.db
    const id = req.params.id
    const { status, resolution, resolution_reason, blocked_ip, resolved_by } = req.body

    if (!ObjectId.isValid(id)) return res.status(400).json({ success: false, message: "Invalid incident id" })

    const update = {
      status,
      resolution,
      resolution_reason,
      blocked_ip: blocked_ip || null,
      resolved_by,
      resolved_at: new Date(),
      updated_at: new Date()
    }

    const result = await db.collection("incidents").findOneAndUpdate(
      { _id: new ObjectId(id) },
      { $set: update },
      { returnDocument: "after" }
    )

    res.json({ success: true, message: "Incident closed", data: result.value })
  } catch (err) {
    console.error(err)
    res.status(500).json({ success: false, error: err.message })
  }
})

module.exports = router