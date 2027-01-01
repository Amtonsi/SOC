import java.nio.file.*;
import java.util.*;
import java.io.*;
import org.apache.lucene.index.*;
import org.apache.lucene.store.*;
import org.apache.lucene.document.*;
import org.apache.lucene.util.*;
public class Saved {
 public static void main(String[] a) throws Exception {
  for(String s:a) {
   Path p=Path.of(s);
   int count=0;
   try (Directory directory=FSDirectory.open(p); DirectoryReader reader=DirectoryReader.open(directory);
        BufferedWriter out=Files.newBufferedWriter(p.resolveSibling(p.getFileName()+".jsonl"))) {
    for(var ctx:reader.leaves()) {
     var leaf=ctx.reader(); Bits live=leaf.getLiveDocs(); StoredFields fields=leaf.storedFields();
     for (int i=0;i<leaf.maxDoc();i++){
      if(live!=null && !live.get(i))continue;
      Document doc=fields.document(i);
      var buf=doc.getBinaryValue("_source");
      if(buf!=null){
       String json=buf.utf8ToString();
       if(json.matches("(?s).*\"type\"\\s*:\\s*\"(visualization|dashboard|search|index-pattern)\".*")){
        out.write(Base64.getEncoder().encodeToString(json.getBytes(java.nio.charset.StandardCharsets.UTF_8)));
        out.newLine();count++;
       }
      }
     }
    }
    System.out.println("objects="+count+" total="+reader.numDocs());
   }
  }
 }
}
