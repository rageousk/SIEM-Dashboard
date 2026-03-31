require("dotenv").config()
const { MongoClient } = require("mongodb")

async function test() {
  try {
    const client = new MongoClient(process.env.MONGO_URI)
    await client.connect()

    console.log("✅ Connected to MongoDB Atlas")

    const db = client.db(process.env.DB_NAME)
    console.log("Using database:", process.env.DB_NAME)

    const collections = await db.listCollections().toArray()
    console.log("Collections in this database:", collections.map(c => c.name))

    await client.close()
    console.log("Connection closed")
  } catch (err) {
    console.error("❌ MongoDB connection error:", err)
  }
}

test()