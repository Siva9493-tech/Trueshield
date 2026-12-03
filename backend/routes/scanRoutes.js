const express = require("express");
const multer = require("multer");
const controller = require("../controllers/scanController");
const router = express.Router();

const maxMb = Number(process.env.MAX_FILE_MB || 10);
const upload = multer({
  storage: multer.memoryStorage(),
  limits: { fileSize: maxMb * 1024 * 1024, files: 1 }
});

router.post("/text", controller.scanText);
router.post("/url", controller.scanUrl);
router.post("/file", upload.single("file"), controller.scanFile);
module.exports = router;