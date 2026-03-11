require("dotenv").config()

const express = require("express")
const cors = require("cors")
const { MongoClient } = require("mongodb")

const app = express()
app.use(cors())
app.use(express.json())

const client = new MongoClient(process.env.MONGO_URI)

let db

async function startServer() {

  await client.connect()

  db = client.db(process.env.DB_NAME)

  app.locals.db = db

  console.log("Connected to MongoDB")

  const incidentRoutes = require("./routes/incidents")
  const threatRoutes = require("./routes/threat")
  const statsRoutes = require("./routes/stats")

  app.get("/", (req, res) => {
    res.send("Server is alive!")
  })
  
  app.use("/api/incidents", incidentRoutes)
  app.use("/api/threat", threatRoutes)
  app.use("/api/stats", statsRoutes)

  app.listen(process.env.PORT, () => {
    console.log(`Server running on port ${process.env.PORT}`)
  })
}

startServer()