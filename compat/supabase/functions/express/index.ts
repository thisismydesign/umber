// A server that knows nothing of Deno, and a package that reads files of its own.
import express from "npm:express@5.1.0";
import PDFDocument from "npm:pdfkit@0.17.2";

const app = express();
app.use(express.json());
app.post("/express/echo", (request, answer) => answer.json({ sent: request.body }));
app.get("/express/pdf", (_, answer) => {
  const document = new PDFDocument();
  document.pipe(answer);
  document.text("Hello");
  document.end();
});
app.listen(3000);
