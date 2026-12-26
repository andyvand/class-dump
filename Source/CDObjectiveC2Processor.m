// -*- mode: ObjC -*-

//  This file is part of class-dump, a utility for examining the Objective-C segment of Mach-O files.
//  Copyright (C) 1997-2019 Steve Nygard.

#import "CDObjectiveC2Processor.h"

#import "CDMachOFile.h"
#import "CDSection.h"
#import "CDLCSegment.h"
#import "CDMachOFileDataCursor.h"
#import "CDOCClass.h"
#import "CDOCMethod.h"
#import "CDOCInstanceVariable.h"
#import "CDLCSymbolTable.h"
#import "CDOCCategory.h"
#import "CDClassDump.h"
#import "CDSymbol.h"
#import "CDOCProperty.h"
#import "cd_objc2.h"
#import "CDProtocolUniquer.h"
#import "CDOCClassReference.h"
#import "CDSwiftDemangler.h"
#import "CDDyldCache.h"

@implementation CDObjectiveC2Processor
{
}

- (void)loadProtocols;
{
    CDSection *section = [[self.machOFile dataConstSegment] sectionWithName:@"__objc_protolist"];
    
    CDMachOFileDataCursor *cursor = [[CDMachOFileDataCursor alloc] initWithSection:section];
    while ([cursor isAtEnd] == NO)
        [self protocolAtAddress:[cursor readPtr]];
}

- (void)loadClasses;
{
    CDSection *section = [[self.machOFile dataConstSegment] sectionWithName:@"__objc_classlist"];
    
    CDMachOFileDataCursor *cursor = [[CDMachOFileDataCursor alloc] initWithSection:section];
    while ([cursor isAtEnd] == NO) {
        uint64_t val = [cursor readPtr];
        CDOCClass *aClass = [self loadClassAtAddress:val];
        if (aClass != nil) {
            [self addClass:aClass withAddress:val];
        }
    }
}

- (void)loadCategories;
{
    CDSection *section = [[self.machOFile dataConstSegment] sectionWithName:@"__objc_catlist"];
    
    CDMachOFileDataCursor *cursor = [[CDMachOFileDataCursor alloc] initWithSection:section];
    while ([cursor isAtEnd] == NO) {
        CDOCCategory *category = [self loadCategoryAtAddress:[cursor readPtr]];
        [self addCategory:category];
    }
}

- (CDOCProtocol *)protocolAtAddress:(uint64_t)address;
{
    if (address == 0)
        return nil;

    CDOCProtocol *protocol = [self.protocolUniquer protocolWithAddress:address];
    if (protocol == nil) {
        protocol = [[CDOCProtocol alloc] init];
        [self.protocolUniquer setProtocol:protocol withAddress:address];

        CDMachOFileDataCursor *cursor = [[CDMachOFileDataCursor alloc] initWithFile:self.machOFile address:address];
        if ([cursor offset] == 0) {
            // Address isn't backed by any segment of the dumped image. If the
            // image has a backing dyld_shared_cache, the descriptor may live
            // there — read just enough (the name field) to record adoption.
            // Without this, adopted protocols defined in other cache images
            // (NSCoding from CoreFoundation, etc.) get logged as "unresolved".
            CDDyldCache *cache = self.machOFile.backingCache;
            if (cache && [cache containsAddress:address]) {
                uint64_t nameAddr = 0;
                // Layout: isa(8), name(8), ... — read the name slot via the
                // cache's chain-decoded pointer read so it lands on a valid VM.
                if ([cache readResolvedPointerAtAddress:address + 8 into:&nameAddr] && nameAddr != 0) {
                    NSString *cacheName = [cache stringAtAddress:nameAddr];
                    if ([cacheName length] > 0) {
                        [protocol setName:[CDSwiftDemangler cleanClassName:cacheName]];
                        return protocol;
                    }
                }
            }
            return nil;
        }
        
        struct cd_objc2_protocol objc2Protocol;
        objc2Protocol.isa                     = [cursor readPtr];
        objc2Protocol.name                    = [cursor readPtr];
        objc2Protocol.protocols               = [cursor readPtr];
        objc2Protocol.instanceMethods         = [cursor readPtr];
        objc2Protocol.classMethods            = [cursor readPtr];
        objc2Protocol.optionalInstanceMethods = [cursor readPtr];
        objc2Protocol.optionalClassMethods    = [cursor readPtr];
        objc2Protocol.instanceProperties      = [cursor readPtr];
        objc2Protocol.size                    = [cursor readInt32];
        objc2Protocol.flags                   = [cursor readInt32];
        objc2Protocol.extendedMethodTypes     = 0;
        
        CDMachOFileDataCursor *extendedMethodTypesCursor = nil;
        BOOL hasExtendedMethodTypesField = objc2Protocol.size > 8 * [self.machOFile ptrSize] + 2 * sizeof(uint32_t);
        if (hasExtendedMethodTypesField) {
            objc2Protocol.extendedMethodTypes = [cursor readPtr];
            if (objc2Protocol.extendedMethodTypes != 0) {
                // The extendedMethodTypes pointer may target a different image
                // in the dyld_shared_cache; for cache-extracted dylibs with
                // chain bits still in the slot, the value can also be raw
                // chain encoding. Build a cursor only when the address
                // resolves to data we can actually read; otherwise skip the
                // extension and use the inline `types` strings instead of
                // asserting.
                CDMachOFileDataCursor *trial = [[CDMachOFileDataCursor alloc]
                    initWithFile:self.machOFile address:objc2Protocol.extendedMethodTypes];
                if ([trial offset] != 0) {
                    extendedMethodTypesCursor = trial;
                }
            }
        }
        
        //NSLog(@"----------------------------------------");
        //NSLog(@"%016lx %016lx %016lx %016lx", objc2Protocol.isa, objc2Protocol.name, objc2Protocol.protocols, objc2Protocol.instanceMethods);
        //NSLog(@"%016lx %016lx %016lx %016lx", objc2Protocol.classMethods, objc2Protocol.optionalInstanceMethods, objc2Protocol.optionalClassMethods, objc2Protocol.instanceProperties);
        
        NSString *str = [self.machOFile stringAtAddress:objc2Protocol.name];
        [protocol setName:[CDSwiftDemangler cleanClassName:str]];
        
        if (objc2Protocol.protocols != 0) {
            [cursor setAddress:objc2Protocol.protocols];
            if ([cursor offset] != 0) {
                uint64_t count = [cursor readPtr];
                if (count > 0x10000) count = 0;
                for (uint64_t index = 0; index < count; index++) {
                    uint64_t val = [cursor readPtr];
                    if (val == 0) continue; // empty slot — no diagnostic
                    // The chained-fixup pass may have missed this slot (multi-
                    // chain start page, or LC stripped by dsc_extractor), in
                    // which case `val` is still the raw chain encoding. Try to
                    // decode it back to a real VM address before treating it
                    // as one.
                    uint64_t resolved = [self.machOFile resolvedAddressForRawValue:val];
                    if (resolved != 0) val = resolved;
                    CDOCProtocol *anotherProtocol = [self protocolAtAddress:val];
                    if (anotherProtocol != nil) {
                        [protocol addProtocol:anotherProtocol];
                    } else {
                        NSLog(@"Note: protocol '%@' references unresolved adopted protocol at 0x%016llx.",
                              protocol.name ?: @"(unnamed)", (unsigned long long)val);
                    }
                }
            }
        }
        
        for (CDOCMethod *method in [self loadMethodsAtAddress:objc2Protocol.instanceMethods extendedMethodTypesCursor:extendedMethodTypesCursor])
            [protocol addInstanceMethod:method];
        
        for (CDOCMethod *method in [self loadMethodsAtAddress:objc2Protocol.classMethods extendedMethodTypesCursor:extendedMethodTypesCursor])
            [protocol addClassMethod:method];
        
        for (CDOCMethod *method in [self loadMethodsAtAddress:objc2Protocol.optionalInstanceMethods extendedMethodTypesCursor:extendedMethodTypesCursor])
            [protocol addOptionalInstanceMethod:method];
        
        for (CDOCMethod *method in [self loadMethodsAtAddress:objc2Protocol.optionalClassMethods extendedMethodTypesCursor:extendedMethodTypesCursor])
            [protocol addOptionalClassMethod:method];
        
        for (CDOCProperty *property in [self loadPropertiesAtAddress:objc2Protocol.instanceProperties])
            [protocol addProperty:property];
    }
    
    return protocol;
}

// Raw bytes at a VM address, from the dumped image when it backs the
// address and from the backing dyld_shared_cache otherwise.
- (NSData *)bytesAtAddress:(uint64_t)address length:(NSUInteger)length;
{
    if (address == 0 || length == 0) return nil;
    if ([self.machOFile segmentContainingAddress:(NSUInteger)address] != nil) {
        NSUInteger offset = [self.machOFile dataOffsetForAddress:(NSUInteger)address];
        NSData *data = self.machOFile.data;
        if (offset != 0 && offset + length <= [data length])
            return [data subdataWithRange:NSMakeRange(offset, length)];
        return nil;
    }
    NSData *data = [self.machOFile.backingCache bytesAtAddress:address length:length];
    return [data length] == length ? data : nil;
}

// In a dyld_shared_cache, a class whose categories were attached at cache
// build time has its baseMethods / baseProperties / baseProtocols pointer
// tagged with bit 0 and aimed at a `relative_list_list_t` instead of a plain
// list:
//     uint32_t entsize, count;
//     struct { uint64_t imageIndex : 16; int64_t listOffset : 48; } [count];
// Each entry is one image's contribution (categories first, the class's own
// list last); listOffset is relative to the entry itself. Return the list
// this image should print for the class: the last entry that lives inside
// the dumped image. Categories are dumped separately from __objc_catlist,
// and lists from other images don't belong in this image's header.
// Untagged addresses are returned unchanged; 0 means "nothing to print".
- (uint64_t)ownListAddressForListPointer:(uint64_t)address;
{
    if ((address & 1) == 0) return address;
    uint64_t base = address & ~1ULL;

    NSData *header = [self bytesAtAddress:base length:8];
    if (header == nil) return 0;
    uint32_t entsize, count;
    memcpy(&entsize, [header bytes], 4);
    memcpy(&count, (const uint8_t *)[header bytes] + 4, 4);
    if (entsize != 8 || count == 0 || count > 0x10000) return 0;

    NSData *entries = [self bytesAtAddress:base + 8 length:(NSUInteger)count * 8];
    if (entries == nil) return 0;
    const uint8_t *e = (const uint8_t *)[entries bytes];
    for (uint32_t index = count; index-- > 0; ) {
        int64_t raw;
        memcpy(&raw, e + (NSUInteger)index * 8, 8);
        uint64_t entryAddress = base + 8 + (uint64_t)index * 8;
        uint64_t list = (uint64_t)((int64_t)entryAddress + (raw >> 16));
        if ([self.machOFile segmentContainingAddress:(NSUInteger)list] != nil)
            return list;
    }
    return 0;
}

// Name of the class whose objc2_class structure sits at `address` in the
// backing dyld_shared_cache (i.e. a class defined by another cache image).
- (NSString *)cacheClassNameAtClassObjectAddress:(uint64_t)address;
{
    CDDyldCache *cache = self.machOFile.backingCache;
    if (cache == nil || address == 0 || ![cache containsAddress:address]) return nil;

    uint64_t dataPtr = 0, nameAddr = 0;
    if (![cache readResolvedPointerAtAddress:address + 32 into:&dataPtr]) return nil;
    dataPtr &= ~7ULL;
    if (dataPtr == 0) return nil;
    // class_ro_t: flags, instanceStart, instanceSize, reserved, ivarLayout, name
    if (![cache readResolvedPointerAtAddress:dataPtr + 24 into:&nameAddr] || nameAddr == 0) return nil;
    NSString *name = [cache stringAtAddress:nameAddr];
    if ([name length] == 0) return nil;
    return [CDSwiftDemangler cleanClassName:name];
}

// Cheaply read just the `name` field out of an objc2_class structure at the
// given address. Used as a fallback when classWithAddress: misses (e.g. the
// target class lives in another image inside a fileset / dyld_shared_cache).
- (NSString *)classNameAtClassObjectAddress:(uint64_t)address;
{
    if (address == 0)
        return nil;

    if ([self.machOFile segmentContainingAddress:(NSUInteger)address] == nil)
        return [self cacheClassNameAtClassObjectAddress:address];

    CDMachOFileDataCursor *cursor = [[CDMachOFileDataCursor alloc] initWithFile:self.machOFile address:address];
    if ([cursor offset] == 0) return nil;

    // Skip isa, superclass, cache, vtable.
    [cursor readPtr];
    [cursor readPtr];
    [cursor readPtr];
    [cursor readPtr];

    // `data` carries flag bits in the low 3.
    uint64_t dataPtr = [cursor readPtr] & ~7ULL;
    if (dataPtr == 0) return nil;

    [cursor setAddress:dataPtr];

    // class_ro_t: flags, instanceStart, instanceSize, [reserved on 64-bit],
    // ivarLayout (ptr), name (ptr), ...
    [cursor readInt32];
    [cursor readInt32];
    [cursor readInt32];
    if ([self.machOFile uses64BitABI])
        [cursor readInt32];
    [cursor readPtr];                 // ivarLayout
    uint64_t nameAddr = [cursor readPtr];
    NSString *name = [self.machOFile stringAtAddress:nameAddr];
    return [CDSwiftDemangler cleanClassName:name];
}

- (CDOCCategory *)loadCategoryAtAddress:(uint64_t)address;
{
    if (address == 0)
        return nil;
    
    CDMachOFileDataCursor *cursor = [[CDMachOFileDataCursor alloc] initWithFile:self.machOFile address:address];
    if ([cursor offset] == 0) return nil;
    
    struct cd_objc2_category objc2Category;
    objc2Category.name               = [cursor readPtr];
    objc2Category.class              = [cursor readPtr];
    objc2Category.instanceMethods    = [cursor readPtr];
    objc2Category.classMethods       = [cursor readPtr];
    objc2Category.protocols          = [cursor readPtr];
    objc2Category.instanceProperties = [cursor readPtr];
    objc2Category.v7                 = [cursor readPtr];
    objc2Category.v8                 = [cursor readPtr];
    //NSLog(@"----------------------------------------");
    //NSLog(@"%016lx %016lx %016lx %016lx", objc2Category.name, objc2Category.class, objc2Category.instanceMethods, objc2Category.classMethods);
    //NSLog(@"%016lx %016lx %016lx %016lx", objc2Category.protocols, objc2Category.instanceProperties, objc2Category.v7, objc2Category.v8);
    
    CDOCCategory *category = [[CDOCCategory alloc] init];
    NSString *str = [self.machOFile stringAtAddress:objc2Category.name];
    [category setName:[CDSwiftDemangler cleanClassName:str]];
    
    for (CDOCMethod *method in [self loadMethodsAtAddress:objc2Category.instanceMethods])
        [category addInstanceMethod:method];
    
    for (CDOCMethod *method in [self loadMethodsAtAddress:objc2Category.classMethods])
        [category addClassMethod:method];

    for (CDOCProtocol *protocol in [self.protocolUniquer uniqueProtocolsAtAddresses:[self protocolAddressListAtAddress:objc2Category.protocols]])
        [category addProtocol:protocol];
    
    for (CDOCProperty *property in [self loadPropertiesAtAddress:objc2Category.instanceProperties])
        [category addProperty:property];
    
    {
        uint64_t classNameAddress = address + [self.machOFile ptrSize];
        
        NSString *externalClassName = nil;
        if ([self.machOFile hasRelocationEntryForAddress2:classNameAddress]) {
            externalClassName = [self.machOFile externalClassNameForAddress2:classNameAddress];
            //NSLog(@"category: got external class name (2): %@", [category className]);
        } else if ([self.machOFile hasRelocationEntryForAddress:classNameAddress]) {
            externalClassName = [self.machOFile externalClassNameForAddress:classNameAddress];
            //NSLog(@"category: got external class name (1): %@", [aClass className]);
        } else if (objc2Category.class != 0) {
            CDOCClass *aClass = [self classWithAddress:objc2Category.class];
            if (aClass != nil) {
                category.classRef = [[CDOCClassReference alloc] initWithClassObject:aClass];
            } else {
                // The class isn't in this image's class table (typical for
                // categories on classes that live in another image of a
                // fileset / dyld_shared_cache). Try to read the class's name
                // straight out of its objc2_class structure, and try the
                // symbol table for a matching _OBJC_CLASS_$_<name> symbol so
                // the category still references a real, named class instead
                // of dumping as `(null) (CategoryName)`.
                NSString *resolvedName = [self classNameAtClassObjectAddress:objc2Category.class];
                if ([resolvedName length] > 0) {
                    CDSymbol *classSymbol = [[self.machOFile symbolTable] symbolForClassName:resolvedName];
                    if (classSymbol != nil)
                        category.classRef = [[CDOCClassReference alloc] initWithClassSymbol:classSymbol];
                    else
                        category.classRef = [[CDOCClassReference alloc] initWithClassName:resolvedName];
                }
            }
        }

        if (externalClassName != nil) {
            CDSymbol *classSymbol = [[self.machOFile symbolTable] symbolForExternalClassName:externalClassName];
            if (classSymbol != nil)
                category.classRef = [[CDOCClassReference alloc] initWithClassSymbol:classSymbol];
            else
                category.classRef = [[CDOCClassReference alloc] initWithClassName:externalClassName];
        }
    }
    
    return category;
}

- (CDOCClass *)loadClassAtAddress:(uint64_t)address;
{
    if (address == 0)
        return nil;
    
    CDOCClass *class = [self classWithAddress:address];
    if (class)
        return class;
    
    //NSLog(@"%s, address=%016lx", __cmd, address);
    
    CDMachOFileDataCursor *cursor = [[CDMachOFileDataCursor alloc] initWithFile:self.machOFile address:address];
    if ([cursor offset] == 0) return nil;
    
    struct cd_objc2_class objc2Class;
    objc2Class.isa        = [cursor readPtr];
    objc2Class.superclass = [cursor readPtr];
    objc2Class.cache      = [cursor readPtr];
    objc2Class.vtable     = [cursor readPtr];

    uint64_t value        = [cursor readPtr];
    class.isSwiftClass    = (value & 0x1) != 0;
    objc2Class.data       = value & ~7;

    objc2Class.reserved1  = [cursor readPtr];
    objc2Class.reserved2  = [cursor readPtr];
    objc2Class.reserved3  = [cursor readPtr];
    //NSLog(@"%016lx %016lx %016lx %016lx", objc2Class.isa, objc2Class.superclass, objc2Class.cache, objc2Class.vtable);
    //NSLog(@"%016lx %016lx %016lx %016lx", objc2Class.data, objc2Class.reserved1, objc2Class.reserved2, objc2Class.reserved3);
    
    NSParameterAssert(objc2Class.data != 0);
    [cursor setAddress:objc2Class.data];

    struct cd_objc2_class_ro_t objc2ClassData;
    objc2ClassData.flags         = [cursor readInt32];
    objc2ClassData.instanceStart = [cursor readInt32];
    objc2ClassData.instanceSize  = [cursor readInt32];
    if ([self.machOFile uses64BitABI])
        objc2ClassData.reserved  = [cursor readInt32];
    else
        objc2ClassData.reserved = 0;
    
    objc2ClassData.ivarLayout     = [cursor readPtr];
    objc2ClassData.name           = [cursor readPtr];
    objc2ClassData.baseMethods    = [cursor readPtr];
    objc2ClassData.baseProtocols  = [cursor readPtr];
    objc2ClassData.ivars          = [cursor readPtr];
    objc2ClassData.weakIvarLayout = [cursor readPtr];
    objc2ClassData.baseProperties = [cursor readPtr];
    
    //NSLog(@"%08x %08x %08x %08x", objc2ClassData.flags, objc2ClassData.instanceStart, objc2ClassData.instanceSize, objc2ClassData.reserved);
    
    //NSLog(@"%016lx %016lx %016lx %016lx", objc2ClassData.ivarLayout, objc2ClassData.name, objc2ClassData.baseMethods, objc2ClassData.baseProtocols);
    //NSLog(@"%016lx %016lx %016lx %016lx", objc2ClassData.ivars, objc2ClassData.weakIvarLayout, objc2ClassData.baseProperties);
    NSString *str = [self.machOFile stringAtAddress:objc2ClassData.name];
    str = [CDSwiftDemangler cleanClassName:str];
    //NSLog(@"name = %@", str);

    CDOCClass *aClass = [[CDOCClass alloc] init];
    [aClass setName:str];
    
    for (CDOCMethod *method in [self loadMethodsAtAddress:objc2ClassData.baseMethods])
        [aClass addInstanceMethod:method];
    
    aClass.instanceVariables = [self loadIvarsAtAddress:objc2ClassData.ivars];
    
    {
        CDSymbol *classSymbol = [[self.machOFile symbolTable] symbolForClassName:str];
        
        if (classSymbol != nil)
            aClass.isExported = [classSymbol isExternal];
    }
    
    {
        uint64_t classNameAddress = address + [self.machOFile ptrSize];
        
        NSString *superClassName = nil;
        if ([self.machOFile hasRelocationEntryForAddress2:classNameAddress]) {
            superClassName = [self.machOFile externalClassNameForAddress2:classNameAddress];
            //NSLog(@"class: got external class name (2): %@", [aClass superClassName]);
        } else if ([self.machOFile hasRelocationEntryForAddress:classNameAddress]) {
            superClassName = [self.machOFile externalClassNameForAddress:classNameAddress];
            //NSLog(@"class: got external class name (1): %@", [aClass superClassName]);
        } else if (objc2Class.superclass != 0) {
            CDOCClass *sc = [self loadClassAtAddress:objc2Class.superclass];
            if (sc != nil) {
                aClass.superClassRef = [[CDOCClassReference alloc] initWithClassObject:sc];
            } else {
                // Superclass lives in another image of the shared cache
                // (NSObject, most of the time): take its name from there.
                NSString *cacheName = [self cacheClassNameAtClassObjectAddress:objc2Class.superclass];
                if ([cacheName length] > 0)
                    aClass.superClassRef = [[CDOCClassReference alloc] initWithClassName:cacheName];
            }
        }
        
        if (superClassName) {
            CDSymbol *superClassSymbol = [[self.machOFile symbolTable] symbolForExternalClassName:superClassName];
            if (superClassSymbol)
                aClass.superClassRef = [[CDOCClassReference alloc] initWithClassSymbol:superClassSymbol];
            else
                aClass.superClassRef = [[CDOCClassReference alloc] initWithClassName:superClassName];
        }
    }
    
    for (CDOCMethod *method in [self loadMethodsOfMetaClassAtAddress:objc2Class.isa])
        [aClass addClassMethod:method];
    
    // Process protocols
    for (CDOCProtocol *protocol in [self.protocolUniquer uniqueProtocolsAtAddresses:[self protocolAddressListAtAddress:objc2ClassData.baseProtocols]])
        [aClass addProtocol:protocol];
    
    for (CDOCProperty *property in [self loadPropertiesAtAddress:objc2ClassData.baseProperties])
        [aClass addProperty:property];
    
    return aClass;
}

- (NSArray *)loadPropertiesAtAddress:(uint64_t)address;
{
    NSMutableArray *properties = [NSMutableArray array];
    address = [self ownListAddressForListPointer:address];
    if (address != 0) {
        struct cd_objc2_list_header listHeader;
        
        CDMachOFileDataCursor *cursor = [[CDMachOFileDataCursor alloc] initWithFile:self.machOFile address:address];
        if ([cursor offset] == 0) return nil;
        //NSLog(@"property list data offset: %lu", [cursor offset]);
        
        listHeader.entsize = [cursor readInt32];
        listHeader.count = [cursor readInt32];
        if (listHeader.count > 0x10000) return nil;

        for (uint32_t index = 0; index < listHeader.count; index++) {
            struct cd_objc2_property objc2Property;
            
            objc2Property.name = [cursor readPtr];
            objc2Property.attributes = [cursor readPtr];
            NSString *name = [self.machOFile stringAtAddress:objc2Property.name];
            NSString *attributes = [self.machOFile stringAtAddress:objc2Property.attributes];
            // An unresolvable name/attribute pointer means this isn't a
            // real property entry; a nil name would crash the visitors.
            if (name == nil || attributes == nil) continue;
            
            CDOCProperty *property = [[CDOCProperty alloc] initWithName:name attributes:attributes];
            [properties addObject:property];
        }
    }
    
    return properties;
}

// This just gets the methods.
- (NSArray *)loadMethodsOfMetaClassAtAddress:(uint64_t)address;
{
    if (address == 0)
        return nil;
    
    CDMachOFileDataCursor *cursor = [[CDMachOFileDataCursor alloc] initWithFile:self.machOFile address:address];
    if ([cursor offset] == 0) return nil;
    
    struct cd_objc2_class objc2Class;
    objc2Class.isa        = [cursor readPtr];
    objc2Class.superclass = [cursor readPtr];
    objc2Class.cache      = [cursor readPtr];
    objc2Class.vtable     = [cursor readPtr];
    objc2Class.data       = [cursor readPtr];
    objc2Class.reserved1  = [cursor readPtr];
    objc2Class.reserved2  = [cursor readPtr];
    objc2Class.reserved3  = [cursor readPtr];
    //NSLog(@"%016lx %016lx %016lx %016lx", objc2Class.isa, objc2Class.superclass, objc2Class.cache, objc2Class.vtable);
    //NSLog(@"%016lx %016lx %016lx %016lx", objc2Class.data, objc2Class.reserved1, objc2Class.reserved2, objc2Class.reserved3);
    
    NSParameterAssert(objc2Class.data != 0);
    [cursor setAddress:objc2Class.data];

    struct cd_objc2_class_ro_t objc2ClassData;
    objc2ClassData.flags         = [cursor readInt32];
    objc2ClassData.instanceStart = [cursor readInt32];
    objc2ClassData.instanceSize  = [cursor readInt32];
    if ([self.machOFile uses64BitABI])
        objc2ClassData.reserved  = [cursor readInt32];
    else
        objc2ClassData.reserved = 0;
    
    objc2ClassData.ivarLayout     = [cursor readPtr];
    objc2ClassData.name           = [cursor readPtr];
    objc2ClassData.baseMethods    = [cursor readPtr];
    objc2ClassData.baseProtocols  = [cursor readPtr];
    objc2ClassData.ivars          = [cursor readPtr];
    objc2ClassData.weakIvarLayout = [cursor readPtr];
    objc2ClassData.baseProperties = [cursor readPtr];
    
    return [self loadMethodsAtAddress:objc2ClassData.baseMethods];
}

- (NSArray *)loadMethodsAtAddress:(uint64_t)address;
{
    return [self loadMethodsAtAddress:address extendedMethodTypesCursor:nil];
}

- (NSArray *)loadMethodsAtAddress:(uint64_t)address extendedMethodTypesCursor:(CDMachOFileDataCursor *)extendedMethodTypesCursor;
{
    NSMutableArray *methods = [NSMutableArray array];

    address = [self ownListAddressForListPointer:address];
    if (address == 0) return methods;

    CDMachOFileDataCursor *cursor = [[CDMachOFileDataCursor alloc] initWithFile:self.machOFile address:address];
    if ([cursor offset] == 0) return nil;

    // Modern ObjC method lists encode flag bits in the high bits of entsize:
    //   0x80000000 = "small" / relative method list (12-byte entries, int32 offsets)
    //   0x40000000 = method names are direct selector pointers (not selref slots)
    //   0x00000003 = old fixed/uniqued bits
    uint32_t rawEntsize = [cursor readInt32];
    uint32_t entsize    = rawEntsize & 0x0000FFFC;
    BOOL isSmall        = (rawEntsize & 0x80000000) != 0;
    BOOL directSelector = (rawEntsize & 0x40000000) != 0;
    BOOL sharedTypes    = (rawEntsize & 0x20000000) != 0;
    uint32_t count      = [cursor readInt32];
    if (count > 0x10000) return methods;

    if (isSmall) {
        // Non-zero only when this method list sits inside the backing
        // dyld_shared_cache (i.e. the image was extracted from it).
        uint64_t sharedSelectorBase = 0;
        CDDyldCache *backingCache = self.machOFile.backingCache;
        if (backingCache != nil && [backingCache containsAddress:address]) {
            sharedSelectorBase = [backingCache relativeMethodSelectorBaseAddress];
        }

        // entsize should be 12 (3 × int32). The relative offsets are signed
        // int32 values relative to the position of *that* offset slot.
        for (uint32_t index = 0; index < count; index++) {
            uint64_t entryOffset = [cursor offset];

            int32_t  nameOff = (int32_t)[cursor readInt32];
            int32_t  typeOff = (int32_t)[cursor readInt32];
            int32_t  impOff  = (int32_t)[cursor readInt32];
            (void)entryOffset;

            uint64_t nameSlotAddr  = address + (entryOffset - [self firstByteOffsetOf:cursor address:address]) + 0;
            // Simpler: convert entryOffset (file offset) back to a vmaddr by
            // using the cursor's machO mapping.
            CDLCSegment *seg = [self.machOFile segmentContainingAddress:address];
            (void)seg;

            // Compute vmaddr of each int32 slot, then compute target vmaddrs.
            uint64_t headerVMAddr = address + 8;        // entries start 8 bytes after entsize/count
            uint64_t entryVMAddr  = headerVMAddr + (uint64_t)index * 12;

            uint64_t nameSlotVMAddr = entryVMAddr + 0;
            uint64_t typeSlotVMAddr = entryVMAddr + 4;
            uint64_t impSlotVMAddr  = entryVMAddr + 8;

            uint64_t nameTargetVMAddr = (uint64_t)((int64_t)nameSlotVMAddr + (int64_t)nameOff);
            uint64_t typeTargetVMAddr = (uint64_t)((int64_t)typeSlotVMAddr + (int64_t)typeOff);
            uint64_t impVMAddr        = (uint64_t)((int64_t)impSlotVMAddr  + (int64_t)impOff);

            // For non-direct selectors, nameTargetVMAddr points to a selector
            // reference slot (a 64-bit pointer to the actual UTF-8 string).
            // For direct selectors, nameTargetVMAddr points to the string itself.
            NSString *name = nil;
            // Method lists that live inside a dyld_shared_cache don't use
            // slot-relative name offsets at all: the cache builder rewrites
            // every `name` field into an offset from one cache-wide selector
            // base (see -[CDDyldCache relativeMethodSelectorBaseAddress]),
            // and dsc_extractor copies the lists out unchanged. Decoding
            // them slot-relative lands at an arbitrary spot in some
            // unrelated string, which is where blank and garbled method
            // names in cache dumps come from. Try the cache base first and
            // only fall through to the on-disk decoding if it doesn't land
            // exactly on the first byte of a string.
            if (sharedSelectorBase != 0) {
                name = [self cacheSelectorAtAddress:(uint64_t)((int64_t)sharedSelectorBase + (int64_t)nameOff)];
            }
            if (name != nil) {
                // resolved against the shared cache
            } else if (directSelector) {
                name = [self.machOFile stringAtAddress:nameTargetVMAddr];
                // Cache-extracted dylibs frequently emit small method lists
                // whose direct-selector nameOff lands a few bytes *inside* the
                // selector instead of at its first byte. Use the canonical
                // string-pool lookup: walk back to the previous NUL and
                // re-read from there. This recovers the real selector for
                // both local __objc_methname strings and cache-shared pool
                // strings. If the bytes around nameTargetVMAddr don't look
                // like a printable C string (e.g. nameOff resolved into
                // executable code), the walk gives up and the method ends up
                // unnamed — same as before.
                if ([self.machOFile nameLooksTruncated:name address:nameTargetVMAddr]) {
                    NSString *recovered = [self.machOFile selectorBySearchingBackwardFrom:nameTargetVMAddr maxBack:64];
                    if (recovered.length > 0) name = recovered;
                }
            } else {
                uint64_t selPtr = [self.machOFile pointerAtAddress:nameTargetVMAddr];
                name = [self.machOFile stringAtAddress:(NSUInteger)selPtr];
                // Fallbacks for cache-extracted dylibs whose small method
                // lists may have been pre-fixed up to point at the selector
                // string directly (the `relativeMethodSelectorsAreDirect`
                // flag wasn't always set historically, and some caches use
                // a mix). If the selref-style read produced nothing, try
                // treating the slot value or the target itself as the
                // string address.
                if ([name length] == 0) {
                    NSString *alt = [self.machOFile stringAtAddress:nameTargetVMAddr];
                    if ([alt length] > 0) name = alt;
                }
            }
            // Newer caches (flag 0x20000000 in the list header) pool the
            // type strings next to the selectors and measure `types` from
            // the same cache-wide base; older ones keep it slot-relative.
            NSString *types = nil;
            if (sharedSelectorBase != 0 && sharedTypes)
                types = [self cacheSelectorAtAddress:(uint64_t)((int64_t)sharedSelectorBase + (int64_t)typeOff)];
            if (types == nil)
                types = [self.machOFile stringAtAddress:typeTargetVMAddr];

            if (extendedMethodTypesCursor) {
                uint64_t extendedMethodTypes = [extendedMethodTypesCursor readPtr];
                NSString *extended = [self.machOFile stringAtAddress:extendedMethodTypes];
                if (extended != nil) types = extended;
            }

            CDOCMethod *method = [[CDOCMethod alloc] initWithName:name typeString:types address:impVMAddr];
            [methods addObject:method];
        }
        return [methods reversedArray];
    }

    // Classic 24-byte (or 12-byte for 32-bit) entries.
    NSParameterAssert(entsize == 3 * [self.machOFile ptrSize]);

    for (uint32_t index = 0; index < count; index++) {
        struct cd_objc2_method objc2Method;

        objc2Method.name  = [cursor readPtr];
        objc2Method.types = [cursor readPtr];
        objc2Method.imp   = [cursor readPtr];
        NSString *name    = [self.machOFile stringAtAddress:objc2Method.name];
        NSString *types   = [self.machOFile stringAtAddress:objc2Method.types];

        if (extendedMethodTypesCursor) {
            uint64_t extendedMethodTypes = [extendedMethodTypesCursor readPtr];
            types = [self.machOFile stringAtAddress:extendedMethodTypes];
        }

        CDOCMethod *method = [[CDOCMethod alloc] initWithName:name typeString:types address:objc2Method.imp];
        [methods addObject:method];
    }

    return [methods reversedArray];
}

// Selector string at a cache vmaddr, or nil unless `address` is the first
// byte of a non-empty string (preceded by a NUL) in the backing cache.
- (NSString *)cacheSelectorAtAddress:(uint64_t)address;
{
    CDDyldCache *cache = self.machOFile.backingCache;
    if (cache == nil || address == 0) return nil;
    NSData *prev = [cache bytesAtAddress:address - 1 length:2];
    if ([prev length] < 2) return nil;
    const uint8_t *b = (const uint8_t *)[prev bytes];
    if (b[0] != 0 || b[1] == 0) return nil;
    NSString *name = [cache stringAtAddress:address];
    return [name length] > 0 ? name : nil;
}

- (uint64_t)firstByteOffsetOf:(CDMachOFileDataCursor *)cursor address:(uint64_t)address
{
    // Helper for symmetry; not used in the small-list path above (we recompute
    // VM addresses directly).
    (void)cursor;
    return address;
}

- (NSArray *)loadIvarsAtAddress:(uint64_t)address;
{
    NSMutableArray *ivars = [NSMutableArray array];
    
    if (address != 0) {
        CDMachOFileDataCursor *cursor = [[CDMachOFileDataCursor alloc] initWithFile:self.machOFile address:address];
        if ([cursor offset] == 0) return nil;
        //NSLog(@"ivar list data offset: %lu", [cursor offset]);
        
        struct cd_objc2_list_header listHeader;
        
        listHeader.entsize = [cursor readInt32];
        listHeader.count = [cursor readInt32];
        if (listHeader.count > 0x10000) return nil;

        for (uint32_t index = 0; index < listHeader.count; index++) {
            struct cd_objc2_ivar objc2Ivar;
            
            objc2Ivar.offset    = [cursor readPtr];
            objc2Ivar.name      = [cursor readPtr];
            objc2Ivar.type      = [cursor readPtr];
            objc2Ivar.alignment = [cursor readInt32];
            objc2Ivar.size      = [cursor readInt32];
            
            if (objc2Ivar.name != 0) {
                NSString *name       = [self.machOFile stringAtAddress:objc2Ivar.name];
                NSString *typeString = [self.machOFile stringAtAddress:objc2Ivar.type];
                CDMachOFileDataCursor *offsetCursor = [[CDMachOFileDataCursor alloc] initWithFile:self.machOFile address:objc2Ivar.offset];
                NSUInteger offset = (uint32_t)[offsetCursor readPtr]; // objc-runtime-new.h: "offset is 64-bit by accident" => restrict to 32-bit
                
                CDOCInstanceVariable *ivar = [[CDOCInstanceVariable alloc] initWithName:name typeString:typeString offset:offset];
                [ivars addObject:ivar];
            } else {
                //NSLog(@"%016lx %016lx %016lx  %08x %08x", objc2Ivar.offset, objc2Ivar.name, objc2Ivar.type, objc2Ivar.alignment, objc2Ivar.size);
            }
        }
    }
    
    return ivars;
}

// Returns list of NSNumber containing the protocol addresses
- (NSArray *)protocolAddressListAtAddress:(uint64_t)address;
{
    NSMutableArray *addresses = [[NSMutableArray alloc] init];;
    
    address = [self ownListAddressForListPointer:address];
    if (address != 0) {
        CDMachOFileDataCursor *cursor = [[CDMachOFileDataCursor alloc] initWithFile:self.machOFile address:address];
        if ([cursor offset] == 0) return [addresses copy];

        uint64_t count = [cursor readPtr];
        // Sanity cap: a protocol list should not have millions of entries.
        // Bogus resolution against an unrelated segment can produce huge
        // counts and walk off the end of the file.
        if (count > 0x10000) return [addresses copy];
        for (uint64_t index = 0; index < count; index++) {
            uint64_t val = [cursor readPtr];
            if (val == 0) {
                NSLog(@"Warning: protocol address in protocol list was 0.");
            } else {
                [addresses addObject:[NSNumber numberWithUnsignedLongLong:val]];
            }
        }
    }
    
    return [addresses copy];
}

- (CDSection *)objcImageInfoSection;
{
    return [[self.machOFile dataConstSegment] sectionWithName:@"__objc_imageinfo"];
}

@end
