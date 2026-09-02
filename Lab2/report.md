# Digital Forensics Practical Reports


# Lab 1: Digital Forensics Investigation

## 1. Aim

Understanding the digital forensics investigation process and the methods for preserving evidence, Chain of Custody, forensic imaging and analyzing digital artifacts using forensic tools.

## 2. Objectives

* Understand the job of DFIR First Responder and Forensic Laboratory Analyst.
* Understand the process of collecting, preserving, and documenting digital evidence.
* Understand the significance of Chain of Custody.
* Understand the use of write-blockers for preserving original evidence.
* Utilize FTK Imager for creating and validating forensic disk images.
* Analyze deleted, damaged, hidden, and obfuscated files.
* Examine file metadata and other digital artifacts.
* Understand various phases of presenting digital evidence in court.

## 3. What I Understood

In order to preserve the integrity and authenticity of digital evidence, I realized that digital evidence needed to be collected and documented carefully and properly. The Chain of Custody is an important concept because it documents the custodians of the evidence.

The use of FTK Imager to collect and analyze forensically sound images as well as verify the image integrity through hashing was another skill I gained from the module. Files such as deleted, corrupted, hidden, and misleading files can serve as evidence in investigations.

## 4. Summary

This lab provided practical knowledge of the digital forensic investigation process. I learned how evidence is collected, preserved, imaged, verified, and analysed while maintaining its integrity and reliability for investigation and legal proceedings.


# Lab 2: Forensic Imaging

## 1. Aim

To understand the process of forensic imaging and create an exact bit-by-bit copy of a storage device while maintaining evidence integrity.

## 2. Objectives

* Have an idea about the basic concept of forensic imaging.
* Recognize storage devices and partitions with Linux commands.
* Know the importance of write blockers.
* Keep the audit trail while performing forensic investigations.
* Create raw forensic image using `dc3dd`.
* Verify the authenticity of the forensic images through hashing.
* Mount and analyze a forensic image.
* Understand the role of forensic imaging in preserving the original evidence.

## 3. What I Understood

Forensic imaging involves making an exact copy of a storage device in bits, which includes all the data, whether deleted or hidden, or in any other form.

I learned about using Linux commands such as `df`, `lsblk`, `losetup`, and `blkid` to find out the storage devices. In addition to this, I learned how `dc3dd` command can be used to perform forensics imaging and create a record of the imaging process.

Use of hashing is done to ensure that the forensic image remains the same. Comparison of hashes ensures this.

## 4. Summary

The lab gave me experience in forensic imaging via Linux commands. The lab taught me about identifying storage devices, making forensics images with `dc3dd`, verifying images via hashing, and mounting forensics images.



# Lab 3: Memory Forensics Using Volatility 3

## 1. Aim

To understand memory forensics and analyse RAM dumps using Volatility 3 to identify processes, network activity, malware, injected code, and possible kernel-level threats.

## 2. Objectives

* Understand the purpose of memory forensics.
* Install and use Volatility 3.
* Analyse Windows memory dumps.
* Identify system information using `windows.info`.
* Analyse active and hidden processes using `pslist`, `psscan`, and `pstree`.
* Examine DLLs, handles, and network connections.
* Detect injected or fileless malware using `malfind`.
* Understand SSDT hooking and rootkit detection.
* Investigate suspicious processes and malware from memory dumps.

## 3. What I Understood

I realized that memory forensics makes it possible to analyze data that may be in RAM but not on the disk drive. Volatility 3 employs memory layers, symbol tables, and plugins to conduct forensics.

It is clear from my study that various plugins are employed depending on the type of investigation being done. For instance, `pslist`, `psscan`, and `pstree` are used when conducting analysis on processes while `dlllist` analyzes loaded DLLs and `netscan` is used to find out whether there are any network connections.

`Malfind` plugin helps detect injected code and fileless malware whereas plugins like `ssdt`, `modules`, and `driverscan` help find kernel level attacks and rootkits.

From the practical investigation, I discovered that memory analysis can expose malicious processes and malware such as WannaCry.

## 4. Summary

In this lab, I gained knowledge on memory forensics using Volatility 3. This included how to conduct a memory dump analysis, process and DLL analysis, malware and injection detection, networking analysis, and rootkit/kernel attack analysis. It has shown me how important the analysis of memory is in digital forensics.
