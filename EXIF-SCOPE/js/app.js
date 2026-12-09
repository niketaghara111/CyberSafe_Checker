
// ======================================================
// EXIF SCOPE
// PHASE 3 TO PHASE 7
// IMAGE METADATA & DIGITAL FORENSICS ANALYZER
// ======================================================


// ======================================================
// 1. GLOBAL VARIABLES
// ======================================================

let currentImageURL = null;
let selectedEvidenceFile = null;

let latestRawMetadata = null;
let latestSHA256 = "";

let currentGPS = null;

let mapInstance = null;
let currentMarker = null;

let analysisCounter = 0;


// ======================================================
// 2. HTML ELEMENTS
// ======================================================

// Image Upload
const imageInput = document.getElementById("imageInput");
const browseBtn = document.getElementById("browseBtn");
const dropZone = document.getElementById("dropZone");

// Image Preview
const previewContainer = document.getElementById("previewContainer");
const imagePreview = document.getElementById("imagePreview");
const fileInfo = document.getElementById("fileInfo");

// Metadata
const resultContainer = document.getElementById("resultContainer");
const metadataOutput = document.getElementById("metadataOutput");

// GPS
const gpsContainer = document.getElementById("gpsContainer");
const gpsStatus = document.getElementById("gpsStatus");
const gpsLatitude = document.getElementById("gpsLatitude");
const gpsLongitude = document.getElementById("gpsLongitude");
const gpsAltitude = document.getElementById("gpsAltitude");

const gpsMapSection = document.getElementById("gpsMapSection");
const loadMapBtn = document.getElementById("loadMapBtn");
const gpsMap = document.getElementById("gpsMap");
const googleMapsLink = document.getElementById("googleMapsLink");

// SHA-256
const generateHashBtn = document.getElementById("generateHashBtn");
const hashOutput = document.getElementById("hashOutput");
const copyHashBtn = document.getElementById("copyHashBtn");

const compareHashInput = document.getElementById("compareHashInput");
const verifyHashBtn = document.getElementById("verifyHashBtn");
const integrityResult = document.getElementById("integrityResult");

// Raw Metadata
const viewRawBtn = document.getElementById("viewRawBtn");
const rawMetadataOutput = document.getElementById("rawMetadataOutput");

// JSON Report
const downloadJsonBtn = document.getElementById("downloadJsonBtn");

// PDF Report
const generatePDFBtn = document.getElementById("generatePDFBtn");
const pdfStatus = document.getElementById("pdfStatus");


// ======================================================
// 3. FILE CONFIGURATION
// ======================================================

const allowedTypes = [
    "image/jpeg",
    "image/png",
    "image/webp",
    "image/tiff"
];

const MAX_FILE_SIZE = 15 * 1024 * 1024;


// ======================================================
// 4. INITIAL UI STATE
// ======================================================

function resetAnalysisUI() {

    resultContainer.hidden = true;
    previewContainer.hidden = true;

    if (gpsContainer) {
        gpsContainer.hidden = true;
    }

    if (gpsMapSection) {
        gpsMapSection.hidden = true;
    }

    if (gpsMap) {
        gpsMap.hidden = true;
    }

    if (hashOutput) {
        hashOutput.textContent = "No hash generated";
    }

    if (integrityResult) {
        integrityResult.textContent = "Waiting for verification...";
        integrityResult.style.color = "";
    }

    if (rawMetadataOutput) {
        rawMetadataOutput.textContent = "No metadata loaded.";
        rawMetadataOutput.style.display = "none";
    }

    if (pdfStatus) {
        pdfStatus.textContent = "Ready to generate report.";
    }

    if (loadMapBtn) {
        loadMapBtn.textContent = "LOAD LOCATION MAP";
    }

    if (googleMapsLink) {
        googleMapsLink.removeAttribute("href");
    }

}


// ======================================================
// 5. FILE SIZE FORMATTER
// ======================================================

function formatFileSize(bytes) {

    if (bytes < 1024) {
        return bytes + " Bytes";
    }

    if (bytes < 1024 * 1024) {
        return (bytes / 1024).toFixed(2) + " KB";
    }

    return (bytes / (1024 * 1024)).toFixed(2) + " MB";

}


// ======================================================
// 6. METADATA VALUE FORMATTER
// ======================================================

function getValue(value) {

    if (value === undefined || value === null || value === "") {
        return "Not Available";
    }

    if (value instanceof Date) {
        return value.toISOString();
    }

    if (Array.isArray(value)) {
        return value.join(", ");
    }

    if (typeof value === "object") {

        try {
            return JSON.stringify(value);
        } catch {
            return "Unable to display";
        }

    }

    return String(value);

}


// ======================================================
// 7. IMAGE BROWSE BUTTON
// ======================================================

browseBtn.addEventListener("click", () => {
    imageInput.click();
});

imageInput.addEventListener("change", (event) => {

    const file = event.target.files[0];

    if (file) {
        handleImage(file);
    }

});


// ======================================================
// 8. IMAGE VALIDATION & UPLOAD
// ======================================================

function handleImage(file) {

    // Validate file format first
    if (!allowedTypes.includes(file.type)) {

        alert("Invalid image format! Upload JPG, PNG, WEBP or TIFF.");

        imageInput.value = "";
        return;
    }

    // Validate file size
    if (file.size > MAX_FILE_SIZE) {

        alert("Maximum file size allowed is 15 MB.");

        imageInput.value = "";
        return;
    }

    if (file.size === 0) {

        alert("The selected image file is empty.");

        imageInput.value = "";
        return;
    }

    // Store only a valid file
    selectedEvidenceFile = file;

    // Prevent older analysis from updating the new result
    const thisAnalysis = ++analysisCounter;

    // Reset previous results
    latestRawMetadata = null;
    latestSHA256 = "";
    currentGPS = null;

    resetAnalysisUI();

    // Remove old map
    if (mapInstance) {
        mapInstance.remove();
        mapInstance = null;
        currentMarker = null;
    }

    // Revoke old preview URL
    if (currentImageURL) {
        URL.revokeObjectURL(currentImageURL);
        currentImageURL = null;
    }

    // Create preview URL
    currentImageURL = URL.createObjectURL(file);

    imagePreview.onload = async () => {

        if (thisAnalysis !== analysisCounter) {
            return;
        }

        previewContainer.hidden = false;

        fileInfo.textContent =
            "File Name: " + file.name +
            " | File Size: " + formatFileSize(file.size) +
            " | Format: " + file.type;

        await analyzeMetadata(file, thisAnalysis);

    };

    imagePreview.onerror = () => {

        if (thisAnalysis !== analysisCounter) {
            return;
        }

        previewContainer.hidden = true;

        alert("Unable to preview this image.");

        if (currentImageURL) {
            URL.revokeObjectURL(currentImageURL);
            currentImageURL = null;
        }

    };

    imagePreview.src = currentImageURL;

}


// ======================================================
// 9. EXIF METADATA EXTRACTION
// ======================================================

async function analyzeMetadata(file, thisAnalysis = analysisCounter) {

    resultContainer.hidden = false;

    metadataOutput.textContent =
        "Analyzing image metadata...\nPlease wait.";

    if (typeof exifr === "undefined") {

        metadataOutput.textContent =
            "ERROR: EXIFR library not loaded. Check your internet connection.";

        return;
    }

    try {

        // Extract EXIF metadata
        const exifData = await exifr.parse(file);

        if (thisAnalysis !== analysisCounter) {
            return;
        }

        latestRawMetadata = exifData || null;

        const imageWidth = imagePreview.naturalWidth;
        const imageHeight = imagePreview.naturalHeight;

        // Metadata fields
        const metadata = {

            "FILE INFORMATION": "",

            "File Name": file.name,
            "File Size": formatFileSize(file.size),
            "File Format": file.type || "Unknown",
            "Image Width": imageWidth + " pixels",
            "Image Height": imageHeight + " pixels",

            "CAMERA INFORMATION": "",

            "Camera Make": getValue(exifData?.Make),
            "Camera Model": getValue(exifData?.Model),
            "Lens Model": getValue(exifData?.LensModel),
            "Software": getValue(exifData?.Software),

            "PHOTOGRAPHY INFORMATION": "",

            "Date Taken": getValue(exifData?.DateTimeOriginal),
            "Date Created": getValue(exifData?.CreateDate),
            "Date Modified": getValue(exifData?.ModifyDate),

            "ISO": getValue(exifData?.ISO),
            "Aperture": getValue(exifData?.FNumber),
            "Shutter Speed": getValue(exifData?.ExposureTime),
            "Focal Length": getValue(exifData?.FocalLength),
            "Flash": getValue(exifData?.Flash),

            "IMAGE INFORMATION": "",

            "Orientation": getValue(exifData?.Orientation),
            "Color Space": getValue(exifData?.ColorSpace),
            "White Balance": getValue(exifData?.WhiteBalance)

        };

        // Build metadata output
        let output = "========== EXIF SCOPE REPORT ==========\n\n";

        for (const [key, value] of Object.entries(metadata)) {

            if (value === "") {
                output += "\n--- " + key + " ---\n";
            } else {
                output += key + ": " + value + "\n";
            }

        }

        output += "\n=======================================\n";

        output += exifData
            ? "Metadata Status: Metadata extracted. Some fields may be missing."
            : "Metadata Status: No EXIF metadata detected.";

        metadataOutput.textContent = output;

        // Extract GPS
        await analyzeGPS(file, thisAnalysis);

        console.log("EXIF Metadata:", exifData);

    }

    catch (error) {

        if (thisAnalysis !== analysisCounter) {
            return;
        }

        console.error("Metadata Error:", error);

        metadataOutput.textContent =
            "Metadata extraction failed.\nError: " + error.message;

    }

}


// ======================================================
// 10. GPS METADATA EXTRACTION
// ======================================================

async function analyzeGPS(file, thisAnalysis = analysisCounter) {

    if (!gpsContainer) {
        return;
    }

    gpsContainer.hidden = false;

    gpsMapSection.hidden = true;
    gpsMap.hidden = true;

    gpsStatus.textContent = "Checking GPS metadata...";

    gpsLatitude.textContent = "Not Available";
    gpsLongitude.textContent = "Not Available";
    gpsAltitude.textContent = "Not Available";

    currentGPS = null;

    if (mapInstance) {
        mapInstance.remove();
        mapInstance = null;
        currentMarker = null;
    }

    try {

        if (typeof exifr === "undefined") {
            throw new Error("EXIFR library not loaded.");
        }

        const gpsData = await exifr.gps(file);

        if (thisAnalysis !== analysisCounter) {
            return;
        }

        if (
            !gpsData ||
            !Number.isFinite(gpsData.latitude) ||
            !Number.isFinite(gpsData.longitude)
        ) {

            gpsStatus.textContent =
                "GPS metadata not found in this image.";

            return;
        }

        const latitude = gpsData.latitude;
        const longitude = gpsData.longitude;

        // Validate GPS coordinates
        if (
            latitude < -90 ||
            latitude > 90 ||
            longitude < -180 ||
            longitude > 180
        ) {

            gpsStatus.textContent =
                "Invalid GPS coordinates detected.";

            return;
        }

        currentGPS = {

            latitude: latitude,
            longitude: longitude,
            altitude: gpsData.altitude ?? null

        };

        // Display GPS information
        gpsLatitude.textContent = latitude.toFixed(6);

        gpsLongitude.textContent = longitude.toFixed(6);

        gpsAltitude.textContent =
            currentGPS.altitude !== null
                ? currentGPS.altitude + " meters"
                : "Not Available";

        gpsStatus.textContent =
            "GPS metadata successfully extracted.";

        // Google Maps link
        googleMapsLink.href =
            "https://www.google.com/maps?q=" +
            latitude + "," + longitude;

        gpsMapSection.hidden = false;

    }

    catch (error) {

        if (thisAnalysis !== analysisCounter) {
            return;
        }

        console.error("GPS Extraction Error:", error);

        gpsStatus.textContent =
            "Unable to extract GPS metadata from this image.";

    }

}


// ======================================================
// 11. LOAD INTERACTIVE GPS MAP
// ======================================================

loadMapBtn.addEventListener("click", () => {

    if (!currentGPS) {

        alert("GPS coordinates are not available.");
        return;
    }

    if (typeof L === "undefined") {

        alert("Map library not loaded. Check your internet connection.");
        return;
    }

    const lat = currentGPS.latitude;
    const lon = currentGPS.longitude;

    gpsMap.hidden = false;

    if (mapInstance) {
        mapInstance.remove();
        mapInstance = null;
    }

    // Create Leaflet map
    mapInstance = L.map("gpsMap").setView([lat, lon], 15);

    // Load OpenStreetMap tiles only after user clicks
    L.tileLayer(
        "https://{s}.tile.openstreetmap.org/{z}/{x}/{y}.png",
        {
            attribution: "&copy; OpenStreetMap contributors",
            maxZoom: 19
        }
    ).addTo(mapInstance);

    // Add GPS marker
    currentMarker = L.marker([lat, lon]).addTo(mapInstance);

    currentMarker.bindPopup(
        "EXIF SCOPE - Image GPS Location"
    ).openPopup();

    setTimeout(() => {

        if (mapInstance) {
            mapInstance.invalidateSize();
        }

    }, 100);

    loadMapBtn.textContent = "REFRESH LOCATION MAP";

});


// ======================================================
// 12. DRAG & DROP
// ======================================================

dropZone.addEventListener("dragover", (event) => {

    event.preventDefault();

    dropZone.style.borderColor = "#00d9ff";

});

dropZone.addEventListener("dragleave", () => {

    dropZone.style.borderColor = "#17647b";

});

dropZone.addEventListener("drop", (event) => {

    event.preventDefault();

    dropZone.style.borderColor = "#17647b";

    const file = event.dataTransfer.files[0];

    if (file) {

        handleImage(file);
        imageInput.value = "";

    }

});


// ======================================================
// PHASE 6 - DIGITAL FORENSICS INTEGRITY ANALYZER
// ======================================================


// ======================================================
// 13. SHA-256 GENERATOR
// ======================================================

async function generateSHA256(file) {

    if (!file) {
        throw new Error("Please upload an image first.");
    }

    if (!window.crypto || !window.crypto.subtle) {

        throw new Error(
            "Secure Web Crypto API unavailable. Use localhost or HTTPS."
        );

    }

    const buffer = await file.arrayBuffer();

    const hashBuffer = await window.crypto.subtle.digest(
        "SHA-256",
        buffer
    );

    const hashArray = Array.from(new Uint8Array(hashBuffer));

    return hashArray
        .map(byte => byte.toString(16).padStart(2, "0"))
        .join("");

}


// ======================================================
// 14. GENERATE SHA-256 BUTTON
// ======================================================

generateHashBtn.addEventListener("click", async () => {

    if (!selectedEvidenceFile) {

        alert("Please upload an image first.");
        return;
    }

    const fileBeingHashed = selectedEvidenceFile;

    generateHashBtn.disabled = true;
    generateHashBtn.textContent = "GENERATING...";

    hashOutput.textContent = "Calculating SHA-256...";

    try {

        const hash = await generateSHA256(fileBeingHashed);

        if (fileBeingHashed !== selectedEvidenceFile) {
            return;
        }

        latestSHA256 = hash;

        hashOutput.textContent = latestSHA256;

        console.log("SHA-256:", latestSHA256);

    }

    catch (error) {

        hashOutput.textContent = error.message;

    }

    finally {

        generateHashBtn.disabled = false;
        generateHashBtn.textContent = "GENERATE HASH";

    }

});


// ======================================================
// 15. COPY SHA-256 HASH
// ======================================================

copyHashBtn.addEventListener("click", async () => {

    if (!latestSHA256) {

        alert("Generate the hash first.");
        return;
    }

    try {

        await navigator.clipboard.writeText(latestSHA256);

        alert("SHA-256 hash copied successfully!");

    }

    catch (error) {

        alert("Unable to copy hash. Please copy it manually.");

    }

});


// ======================================================
// 16. FILE INTEGRITY VERIFICATION
// ======================================================

verifyHashBtn.addEventListener("click", async () => {

    if (!selectedEvidenceFile) {

        alert("Please upload an image first.");
        return;
    }

    const originalHash =
        compareHashInput.value.trim().toLowerCase();

    if (!/^[a-f0-9]{64}$/.test(originalHash)) {

        integrityResult.textContent =
            "Please enter a valid 64-character SHA-256 hash.";

        integrityResult.style.color = "#ff6868";

        return;
    }

    const fileBeingVerified = selectedEvidenceFile;

    verifyHashBtn.disabled = true;
    verifyHashBtn.textContent = "VERIFYING...";

    integrityResult.textContent = "Verifying file integrity...";

    try {

        const currentHash = await generateSHA256(fileBeingVerified);

        if (fileBeingVerified !== selectedEvidenceFile) {
            return;
        }

        latestSHA256 = currentHash;

        hashOutput.textContent = currentHash;

        if (currentHash === originalHash) {

            integrityResult.textContent =
                "MATCH: File content is identical to the reference hash.";

            integrityResult.style.color = "#00e6a0";

        }

        else {

            integrityResult.textContent =
                "MISMATCH: File content differs from the reference hash.";

            integrityResult.style.color = "#ff6868";

        }

    }

    catch (error) {

        integrityResult.textContent = error.message;

    }

    finally {

        verifyHashBtn.disabled = false;
        verifyHashBtn.textContent = "VERIFY INTEGRITY";

    }

});


// ======================================================
// 17. RAW METADATA VIEWER
// ======================================================

viewRawBtn.addEventListener("click", () => {

    if (!selectedEvidenceFile) {

        alert("Please upload an image first.");
        return;
    }

    if (latestRawMetadata === null) {

        rawMetadataOutput.textContent =
            "No EXIF metadata available for this image.";

    }

    else {

        rawMetadataOutput.textContent =
            JSON.stringify(latestRawMetadata, null, 4);

    }

    rawMetadataOutput.style.display = "block";

});


// ======================================================
// 18. JSON FORENSIC REPORT DOWNLOAD
// ======================================================

downloadJsonBtn.addEventListener("click", () => {

    if (!selectedEvidenceFile) {

        alert("Please upload an image first.");
        return;
    }

    const report = {

        project: "EXIF SCOPE",

        reportType: "Digital Forensics Image Analysis",

        generatedAt: new Date().toISOString(),

        evidence: {

            fileName: selectedEvidenceFile.name,

            fileSize: selectedEvidenceFile.size,

            fileType: selectedEvidenceFile.type,

            lastModified: selectedEvidenceFile.lastModified,

            imageWidth: imagePreview.naturalWidth,

            imageHeight: imagePreview.naturalHeight,

            sha256: latestSHA256 || "Not Generated"

        },

        gps: currentGPS || "GPS metadata not available",

        metadata: latestRawMetadata || {},

        note:
            "Metadata is extracted from the supplied file. " +
            "Its authenticity is not independently verified."

    };

    const jsonData = JSON.stringify(report, null, 4);

    const blob = new Blob(
        [jsonData],
        { type: "application/json" }
    );

    const url = URL.createObjectURL(blob);

    const link = document.createElement("a");

    link.href = url;

    link.download = "EXIF-SCOPE-Forensic-Report.json";

    document.body.appendChild(link);

    link.click();

    link.remove();

    setTimeout(() => URL.revokeObjectURL(url), 1000);

    console.log("JSON Report Downloaded");

});


// ======================================================
// PHASE 7 - PROFESSIONAL PDF REPORT GENERATOR
// ======================================================


// ======================================================
// 19. PDF REPORT GENERATOR
// ======================================================

if (generatePDFBtn) {

    generatePDFBtn.addEventListener("click", async () => {

        try {

            if (!selectedEvidenceFile) {

                pdfStatus.textContent =
                    "Please upload an image first.";

                return;
            }

            // Check jsPDF library
            if (
                !window.jspdf ||
                typeof window.jspdf.jsPDF !== "function"
            ) {

                pdfStatus.textContent =
                    "PDF library not loaded. Check the jsPDF CDN script.";

                console.error("jsPDF library unavailable.");

                return;
            }

            const fileForReport = selectedEvidenceFile;

            generatePDFBtn.disabled = true;

            pdfStatus.textContent =
                "Generating professional PDF report...";

            // Generate hash automatically if missing
            if (!latestSHA256) {

                latestSHA256 =
                    await generateSHA256(fileForReport);

            }

            if (fileForReport !== selectedEvidenceFile) {
                throw new Error("The selected image changed. Please try again.");
            }

            const { jsPDF } = window.jspdf;

            const doc = new jsPDF({

                orientation: "portrait",

                unit: "mm",

                format: "a4"

            });

            const pageWidth = doc.internal.pageSize.getWidth();
            const pageHeight = doc.internal.pageSize.getHeight();

            let y = 20;

            const metadata = latestRawMetadata || {};

            // ------------------------------------------
            // PDF PAGE CHECK
            // ------------------------------------------

            function checkPage(height = 10) {

                if (y + height > pageHeight - 18) {

                    doc.addPage();

                    y = 20;

                }

            }

            // ------------------------------------------
            // PDF SECTION HEADING
            // ------------------------------------------

            function addSection(title) {

                checkPage(18);

                doc.setFillColor(15, 35, 55);

                doc.rect(
                    14,
                    y - 5,
                    pageWidth - 28,
                    9,
                    "F"
                );

                doc.setTextColor(0, 190, 220);

                doc.setFontSize(12);

                doc.setFont("helvetica", "bold");

                doc.text(title, 17, y + 1);

                y += 12;

            }

            // ------------------------------------------
            // PDF FIELD
            // ------------------------------------------

            function addField(label, value) {

                let safeValue = getValue(value);

                const lines = doc.splitTextToSize(
                    safeValue,
                    pageWidth - 70
                );

                const height = Math.max(7, lines.length * 5);

                checkPage(height + 5);

                doc.setFont("helvetica", "bold");

                doc.setFontSize(9);

                doc.setTextColor(40, 50, 65);

                doc.text(label + ":", 16, y);

                doc.setFont("helvetica", "normal");

                doc.text(lines, 65, y);

                y += height + 3;

            }

            // ==================================================
            // PDF HEADER
            // ==================================================

            doc.setFillColor(10, 25, 45);

            doc.rect(
                0,
                0,
                pageWidth,
                35,
                "F"
            );

            doc.setTextColor(0, 220, 255);

            doc.setFontSize(22);

            doc.setFont("helvetica", "bold");

            doc.text("EXIF SCOPE", 15, 17);

            doc.setTextColor(255, 255, 255);

            doc.setFontSize(10);

            doc.text(
                "IMAGE METADATA FORENSIC REPORT",
                15,
                26
            );

            y = 45;


            // ==================================================
            // 1. REPORT INFORMATION
            // ==================================================

            addSection("1. REPORT INFORMATION");

            addField("Report Date", new Date().toLocaleString());

            addField("Report ID", "EXIF-" + Date.now());

            addField("Project", "EXIF SCOPE");

            addField(
                "Analysis Type",
                "Digital Forensics Image Metadata Analysis"
            );


            // ==================================================
            // 2. EVIDENCE INFORMATION
            // ==================================================

            addSection("2. EVIDENCE INFORMATION");

            addField("File Name", fileForReport.name);

            addField("File Type", fileForReport.type);

            addField("File Size", formatFileSize(fileForReport.size));

            addField(
                "Last Modified",
                new Date(fileForReport.lastModified).toLocaleString()
            );

            addField(
                "Image Width",
                imagePreview.naturalWidth + " pixels"
            );

            addField(
                "Image Height",
                imagePreview.naturalHeight + " pixels"
            );


            // ==================================================
            // 3. CAMERA INFORMATION
            // ==================================================

            addSection("3. CAMERA INFORMATION");

            addField("Manufacturer", metadata.Make);

            addField("Camera Model", metadata.Model);

            addField("Lens Model", metadata.LensModel);

            addField("Software", metadata.Software);


            // ==================================================
            // 4. PHOTOGRAPHY INFORMATION
            // ==================================================

            addSection("4. PHOTOGRAPHY INFORMATION");

            addField("Date Taken", metadata.DateTimeOriginal);

            addField("Date Created", metadata.CreateDate);

            addField("ISO", metadata.ISO);

            addField("Aperture", metadata.FNumber);

            addField("Exposure Time", metadata.ExposureTime);

            addField("Focal Length", metadata.FocalLength);

            addField("Flash", metadata.Flash);


            // ==================================================
            // 5. GPS INFORMATION
            // ==================================================

            addSection("5. GPS LOCATION INFORMATION");

            addField("Latitude", currentGPS?.latitude);

            addField("Longitude", currentGPS?.longitude);

            addField("Altitude", currentGPS?.altitude);

            if (
                currentGPS?.latitude != null &&
                currentGPS?.longitude != null
            ) {

                addField(
                    "Google Maps URL",
                    "https://www.google.com/maps?q=" +
                    currentGPS.latitude + "," +
                    currentGPS.longitude
                );

            }


            // ==================================================
            // 6. SHA-256 INTEGRITY HASH
            // ==================================================

            addSection("6. SHA-256 INTEGRITY HASH");

            addField("Algorithm", "SHA-256");

            addField("Hash", latestSHA256);


            // ==================================================
            // 7. RAW METADATA SUMMARY
            // ==================================================

            addSection("7. RAW METADATA SUMMARY");

            let rawText;

            try {

                rawText = JSON.stringify(metadata, null, 2);

            }

            catch {

                rawText = "Unable to convert metadata into JSON.";

            }

            if (rawText.length > 12000) {

                rawText =
                    rawText.substring(0, 12000) +
                    "\n[Metadata truncated for PDF]";

            }

            doc.setFont("courier", "normal");

            doc.setFontSize(7);

            doc.setTextColor(40, 40, 40);

            const rawLines = doc.splitTextToSize(
                rawText,
                pageWidth - 30
            );

            for (const line of rawLines) {

                checkPage(5);

                doc.text(line, 15, y);

                y += 4;

            }


            // ==================================================
            // 8. FORENSIC DISCLAIMER
            // ==================================================

            addSection("8. FORENSIC DISCLAIMER");

            const disclaimer =
                "This report presents metadata extracted from the supplied image. " +
                "Metadata may be missing, modified or inaccurate. " +
                "GPS information is shown only when embedded in the image. " +
                "SHA-256 identifies the file's byte-level contents but does not " +
                "prove image authenticity, origin or ownership. " +
                "This educational tool is not a substitute for a complete " +
                "forensic examination or chain-of-custody process.";

            doc.setFont("helvetica", "normal");

            doc.setFontSize(9);

            doc.setTextColor(50, 50, 50);

            const disclaimerLines = doc.splitTextToSize(
                disclaimer,
                pageWidth - 30
            );

            for (const line of disclaimerLines) {

                checkPage(6);

                doc.text(line, 15, y);

                y += 5;

            }


            // ==================================================
            // 9. FOOTER ON ALL PAGES
            // ==================================================

            const totalPages = doc.internal.getNumberOfPages();

            for (let page = 1; page <= totalPages; page++) {

                doc.setPage(page);

                doc.setFont("helvetica", "normal");

                doc.setFontSize(8);

                doc.setTextColor(120, 120, 120);

                doc.text(
                    "EXIF SCOPE | Educational Digital Forensics Report",
                    15,
                    pageHeight - 10
                );

                doc.text(
                    "Page " + page + " of " + totalPages,
                    pageWidth - 15,
                    pageHeight - 10,
                    { align: "right" }
                );

            }


            // ==================================================
            // SAVE PDF
            // ==================================================

            doc.save("EXIF-SCOPE-Forensic-Report.pdf");

            pdfStatus.textContent =
                "PDF report generated successfully.";

            console.log("PDF Report Generated Successfully");

        }

        catch (error) {

            console.error("PDF Error:", error);

            pdfStatus.textContent =
                "PDF generation failed: " + error.message;

        }

        finally {

            generatePDFBtn.disabled = false;

        }

    });

}


// ======================================================
// 20. CLEANUP
// ======================================================

window.addEventListener("beforeunload", () => {

    if (currentImageURL) {

        URL.revokeObjectURL(currentImageURL);

    }

    if (mapInstance) {

        mapInstance.remove();

    }

});


// ======================================================
// 21. APPLICATION LOADED
// ======================================================

console.log("----------------------------------");

console.log("EXIF SCOPE");

console.log("Phase 3 - Image Upload: Loaded");

console.log("Phase 4 - EXIF Extraction: Loaded");

console.log("Phase 5 - GPS Analyzer: Loaded");

console.log("Phase 6 - Integrity Analyzer: Loaded");

console.log("Phase 7 - PDF Generator: Loaded");

console.log("----------------------------------");
