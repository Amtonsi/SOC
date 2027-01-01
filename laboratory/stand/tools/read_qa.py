from pathlib import Path
import logging,os
logging.disable(logging.WARNING)
from dissect.target import Target
lab=Path(__file__).parent
guest=Target.open(lab/'Stream10'/'soc.vmdk')
for f,dst in [('certs/edge-ca.pem','testca.pem'),('secrets/enrollment','test.enroll')]:
    val=guest.fs.path('/etc/amtonsi-soc/'+f).read_bytes()
    assert len(val)>15
    (lab/'private'/dst).write_bytes(val)
    print('QA staging OK',f)
