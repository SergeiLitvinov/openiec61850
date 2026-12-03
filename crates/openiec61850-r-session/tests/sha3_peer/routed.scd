<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="B" release="4">
  <Header id="authored-routed-groups"/>
  <Communication><SubNetwork name="station" type="IP">
    <ConnectedAP iedName="publisher" apName="AP"><Address><P type="IP">192.0.2.1</P></Address>
      <GSE ldInst="LD" cbName="goose"><Address><P type="IP">239.192.0.1</P></Address></GSE>
      <SMV ldInst="LD" cbName="sv"><Address><P type="IP">239.192.0.1</P></Address></SMV>
    </ConnectedAP>
  </SubNetwork></Communication>
  <IED name="publisher"><AccessPoint name="AP"><Server><Authentication/><LDevice inst="LD" ldName="IED">
    <LN0 lnClass="LLN0" inst="" lnType="ln0">
      <DataSet name="goose"><FCDA ldInst="LD" lnClass="LLN0" doName="Mod" daName="stVal" fc="ST"/></DataSet>
      <DataSet name="sv"><FCDA ldInst="LD" lnClass="LLN0" doName="Mod" daName="stVal" fc="ST"/></DataSet>
      <GSEControl name="goose" datSet="goose" type="GOOSE" confRev="1"><IEDName>subscriber</IEDName></GSEControl>
      <SampledValueControl name="sv" datSet="sv" multicast="true" confRev="1" smvID="stream"/>
    </LN0>
  </LDevice></Server></AccessPoint></IED>
  <IED name="subscriber"><AccessPoint name="AP"><LN lnClass="GGIO" inst="1" lnType="client"><Inputs>
    <ExtRef iedName="publisher" ldInst="LD" lnClass="LLN0" doName="Mod" daName="stVal" serviceType="SMV" srcCBName="sv"/>
  </Inputs></LN></AccessPoint></IED>
  <DataTypeTemplates>
    <LNodeType id="ln0" lnClass="LLN0"><DO name="Mod" type="sps"/></LNodeType>
    <LNodeType id="client" lnClass="GGIO"><DO name="Mod" type="sps"/></LNodeType>
    <DOType id="sps" cdc="SPS"><DA name="stVal" bType="BOOLEAN" fc="ST"/></DOType>
  </DataTypeTemplates>
</SCL>
