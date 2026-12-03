<?xml version="1.0" encoding="UTF-8"?>
<!-- Authored structural FC/array fixture; MIT OR Apache-2.0. No normative CDC catalog claim. -->
<SCL xmlns="http://www.iec.ch/61850/2003/SCL" version="2007" revision="B" release="4">
  <Header id="original-fc-projection"/>
  <IED name="A"><AccessPoint name="AP"><Server><LDevice inst="LD0">
    <LN0 lnClass="LLN0" inst="" lnType="ln0"><DataSet name="events">
      <FCDA lnClass="LLN0" doName="Mod" fc="ST"/>
      <FCDA lnClass="LLN0" doName="Mod" fc="MX"/>
      <FCDA lnClass="LLN0" doName="Mod.nested" fc="ST" ix="1"/>
      <FCDA lnClass="LLN0" doName="Mod" daName="status" fc="ST" ix="2"/>
    </DataSet></LN0>
  </LDevice></Server></AccessPoint></IED>
  <DataTypeTemplates>
    <LNodeType id="ln0" lnClass="LLN0"><DO name="Mod" type="root"/></LNodeType>
    <DOType id="root" cdc="SPS">
      <DA name="stFirst" bType="BOOLEAN" fc="ST"><Val>true</Val></DA>
      <DA name="magnitude" bType="FLOAT32" fc="MX"><Val>2.5</Val></DA>
      <SDO name="nested" type="nested" count="2"/>
      <DA name="status" bType="Struct" type="bundle" fc="ST" count="3"/>
      <SDO name="mxOnly" type="onlyMx" count="2"/>
      <DA name="stLast" bType="INT32" fc="ST"><Val>7</Val></DA>
    </DOType>
    <DOType id="nested" cdc="SPS">
      <DA name="measured" bType="INT32" fc="MX"><Val>9</Val></DA>
      <DA name="indicated" bType="INT32" fc="ST"><Val>5</Val></DA>
      <SDO name="deeper" type="leaf"/>
    </DOType>
    <DOType id="leaf" cdc="SPS">
      <DA name="flag" bType="BOOLEAN" fc="ST"><Val>false</Val></DA>
      <DA name="scalar" bType="FLOAT32" fc="MX"><Val>3</Val></DA>
    </DOType>
    <DOType id="onlyMx" cdc="SPS"><DA name="measuredOnly" bType="INT32" fc="MX"><Val>99</Val></DA></DOType>
    <DAType id="bundle"><BDA name="b" bType="BOOLEAN" count="4"/><BDA name="n" bType="INT32"/></DAType>
  </DataTypeTemplates>
</SCL>
