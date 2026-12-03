<?xml version="1.0" encoding="UTF-8"?>
<!-- Authored declaration/path fixture; MIT OR Apache-2.0. Not a normative catalog. -->
<SCL xmlns="http://www.iec.ch/61850/2003/SCL" xmlns:v="urn:authored:vendor" version="2007" revision="B" release="4">
  <Header id="original-fcda-paths"/>
  <IED name="A"><AccessPoint name="AP"><Server><LDevice inst="LD0">
    <LN0 lnClass="LLN0" inst="" lnType="ln0"><DataSet name="events">
      <FCDA lnClass="LLN0" doName="Mod.items" daName="samples.value" fc="ST" ix="1"/>
      <FCDA lnClass="LLN0" doName="Mod" daName="leaf" fc="ST"/>
      <FCDA lnClass="LLN0" doName="Mod" fc="ST"/>
      <FCDA lnClass="LLN0" doName="Mod" daName="leaf" fc="MX"/>
      <FCDA lnClass="LLN0" doName="Mod" daName="unknown" fc="ST"/>
      <FCDA lnClass="LLN0" doName="Mod.items.samples" daName="value" fc="ST" ix="1"/>
      <FCDA lnClass="LLN0" doName="Mod.items" daName="samples.value" fc="ST"/>
      <FCDA ldInst="absent" lnClass="LLN0" doName="Mod" daName="leaf" fc="ST"/>
    </DataSet></LN0>
  </LDevice></Server></AccessPoint></IED>
  <DataTypeTemplates>
    <LNodeType id="ln0" lnClass="LLN0"><DO name="Mod" type="root"/></LNodeType>
    <DOType id="root" cdc="SPS"><SDO name="items" type="sample" count="2"/><DA name="leaf" bType="BOOLEAN" fc="ST"/></DOType>
    <DOType id="sample" cdc="SPS"><DA name="samples" bType="Struct" type="values" fc="ST" count="3"/></DOType>
    <DAType id="values"><BDA name="value" bType="INT32" count="4"/></DAType>
    <DOType id="unused" cdc="SPS"><DA name="bad" bType="not-a-basic-type" fc="ST"/></DOType>
    <Private type="authored"><LNodeType id="ln0" lnClass="LLN0"/></Private>
    <v:LNodeType id="ln0" lnClass="LLN0"/>
  </DataTypeTemplates>
</SCL>
